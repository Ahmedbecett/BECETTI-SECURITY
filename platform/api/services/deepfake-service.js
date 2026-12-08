/**
 * Deepfake defence.
 *
 * A voice-clone fraud call is the highest-loss-per-incident attack in
 * commercial use today: a convincing CFO voice asks for an urgent transfer and
 * one person authorises it. No antivirus, firewall or EDR product sees it,
 * because nothing is compromised — a human is being deceived.
 *
 * Design constraints:
 *
 *  1. **Scoring runs on the endpoint.** Call audio is the most sensitive data a
 *     company holds. Streaming it to a platform for analysis would create a
 *     recording of every board meeting. The agent computes features locally and
 *     reports a verdict plus the feature vector, never audio.
 *
 *  2. **A verdict is a warning, not a block.** A false "this is a deepfake" on
 *     a genuine customer call damages a business relationship. The product
 *     interrupts nothing; it shows the confidence and the features behind it so
 *     the person can decide.
 *
 * The scoring model here is a documented, explainable heuristic rather than an
 * opaque neural network, because an administrator must be able to justify why
 * the tool said "synthetic" to the person on the call.
 */

/**
 * Feature thresholds. These come from published work on synthetic-speech
 * detection:
 *  - Spectral flatness: clone vocoders over-smooth, producing unnaturally
 *    uniform spectra. Human speech has more variance.
 *  - Pitch jitter and shimmer: real vocal folds are irregular; vocoders are
 *    numerically too perfect.
 *  - Formant discontinuity at segment boundaries: concatenative synthesis
 *    produces audible seams that show up as step changes.
 *  - Micro-expression energy (video): diffusion-based face models fail to
 *    reproduce natural idle micro-motion, especially around the eyes.
 */
export const FEATURE_THRESHOLDS = {
  spectralFlatnessMax: 0.42,      // above this, suspiciously uniform
  pitchJitterMin: 0.008,          // below this, suspiciously perfect
  shimmerMin: 0.035,
  formantDiscontinuityMax: 0.12,  // above this, seams between segments
  microMotionMin: 0.004,          // video only: below this, face is too still
  blinkRateMin: 0.08,             // video only: blinks per second
};

/**
 * Score one sample.
 *
 * @param {{mediaKind:'audio'|'video', features:object}} input
 * @returns {{verdict:string, confidence:number, reasons:Array<{feature:string, explanation:string}>}}
 */
export function scoreSample({ mediaKind, features = {} }) {
  const reasons = [];
  let suspiciousPoints = 0;
  let totalPoints = 0;

  const consider = (weight, isSuspicious, feature, explanation) => {
    totalPoints += weight;
    if (isSuspicious) {
      suspiciousPoints += weight;
      reasons.push({ feature, explanation });
    }
  };

  // ------------------------------------------------------------- audio ----
  if (mediaKind === 'audio' || features.spectralFlatness != null) {
    const flatness = num(features.spectralFlatness);
    if (flatness != null) {
      consider(30, flatness > FEATURE_THRESHOLDS.spectralFlatnessMax, 'spectral_flatness',
        `Spectral flatness ${flatness.toFixed(3)} is above ${FEATURE_THRESHOLDS.spectralFlatnessMax}; synthetic voices are usually more uniform than a human vocal tract.`);
    }

    const jitter = num(features.pitchJitter);
    if (jitter != null) {
      consider(20, jitter < FEATURE_THRESHOLDS.pitchJitterMin, 'pitch_jitter',
        `Pitch jitter ${jitter.toFixed(4)} is below ${FEATURE_THRESHOLDS.pitchJitterMin}; real vocal folds are not this regular.`);
    }

    const shimmer = num(features.shimmer);
    if (shimmer != null) {
      consider(20, shimmer < FEATURE_THRESHOLDS.shimmerMin, 'shimmer',
        `Amplitude shimmer ${shimmer.toFixed(4)} is below ${FEATURE_THRESHOLDS.shimmerMin}.`);
    }

    const discontinuity = num(features.formantDiscontinuity);
    if (discontinuity != null) {
      consider(20, discontinuity > FEATURE_THRESHOLDS.formantDiscontinuityMax, 'formant_discontinuity',
        `Formant discontinuity ${discontinuity.toFixed(3)} suggests audible seams between synthesised segments.`);
    }

    const breath = num(features.breathPresence);
    if (breath != null) {
      // Absence of breath noise is not proof, but it is a useful signal.
      consider(10, breath < 0.05, 'breath_presence',
        'Almost no breath noise detected; a live speaker breathes.');
    }
  }

  // ------------------------------------------------------------- video ----
  if (mediaKind === 'video' || features.microMotion != null) {
    const micro = num(features.microMotion);
    if (micro != null) {
      consider(30, micro < FEATURE_THRESHOLDS.microMotionMin, 'micro_motion',
        `Facial micro-motion energy ${micro.toFixed(4)} is below ${FEATURE_THRESHOLDS.microMotionMin}; diffusion models often produce a too-still face.`);
    }

    const blink = num(features.blinkRate);
    if (blink != null) {
      consider(20, blink < FEATURE_THRESHOLDS.blinkRateMin, 'blink_rate',
        `Blink rate ${blink.toFixed(3)}/s is unusually low.`);
    }

    const lipSync = num(features.lipSyncCorrelation);
    if (lipSync != null) {
      consider(30, lipSync < 0.55, 'lip_sync',
        'Lip movement and audio energy are weakly correlated, which is typical of a re-dubbed face.');
    }

    const boundary = num(features.faceBoundaryArtifact);
    if (boundary != null) {
      consider(20, boundary > 0.35, 'face_boundary',
        'A halo or flicker was detected around the face boundary.');
    }
  }

  // No measurable feature: refusing to guess is the only honest answer.
  if (totalPoints === 0) {
    return {
      verdict: 'uncertain',
      confidence: 0,
      reasons: [{ feature: 'insufficient_data', explanation: 'No analysable features were supplied, so no judgement was made.' }],
    };
  }

  const ratio = suspiciousPoints / totalPoints;
  const confidence = Math.round(ratio * 1000) / 1000;

  // Three bands, not two. The middle one is the product being honest: a single
  // weak signal is not enough to accuse someone's customer of fraud on a call.
  let verdict = 'likely_genuine';
  if (ratio >= 0.6) verdict = 'likely_synthetic';
  else if (ratio >= 0.35) verdict = 'uncertain';

  return { verdict, confidence, reasons };
}

/** Interpretation guidance shown next to a verdict in the console. */
export function guidanceFor(verdict) {
  switch (verdict) {
    case 'likely_synthetic':
      return 'High risk. End the call and re-contact the person through a number you already have on file. Never action a payment request from this call.';
    case 'uncertain':
      return 'Inconclusive. Verify any instruction through a second channel before acting on it. Do not treat this as proof either way.';
    default:
      return 'No strong synthetic indicators. This is not a guarantee — sophisticated clones can pass, so keep verifying unusual payment requests.';
  }
}

function num(value) {
  if (value == null) return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}
