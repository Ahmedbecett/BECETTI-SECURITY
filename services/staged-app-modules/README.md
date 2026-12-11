# Staged desktop views (recovered, not compiled)

These eight WinUI pages (and `SupportAssistantView`) were recovered from branches
that never merged into `main`. They are kept here, outside the app project, for
one reason: like every file listed as staged in
`src/Becetti.Security.App/Becetti.Security.App.csproj`, they reference services
that were written against an older Core surface and therefore cannot compile yet.

They were first put back into `src/Becetti.Security.App/Views/` with a
`<Page Remove>` entry to exclude them. **That does not work for WinUI**: the XAML
compiler still generates a partial class for every `.xaml` it finds under the
project, so the page's code-behind was compiled against a ViewModel that was
excluded, and `build-and-test` failed with
`The type or namespace name 'AutonomousDefenseViewModel' could not be found`.
Marking a file as excluded is not the same as making it absent.

So the views live here, in a directory no project includes. To bring a module
back: move its `.xaml` and `.xaml.cs` into `src/Becetti.Security.App/Views/`,
delete the matching `<Compile Remove>` lines for its ViewModel (App) and its
service/models (Core), uncomment its registration in `App.xaml.cs`, and fix the
interface drift in one change.

The matching ViewModels are still under `src/Becetti.Security.App/ViewModels/`
(excluded from compilation) so a module's code stays together in the tree.
