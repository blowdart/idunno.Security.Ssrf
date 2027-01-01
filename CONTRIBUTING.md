# Contributing

🎉 Firstly a huge thank you for taking the time to contribute.🎉

The following is a set of guidelines for contributing to these libraries.
These are just guidelines, not rules, so feel free to use your own judgement, and to propose changes to these guidelines in a pull request.

## Building locally

You will need, at a minimum, a [.NET SDK 11](https://dotnet.microsoft.com/en-us/download/dotnet/11.0) installed.

If you want to use Visual Studio you will need [Visual Studio 2026](https://visualstudio.microsoft.com/downloads/) with the
ASP.NET and web development workload installed. Visual Studio 2026 community edition will work just fine.

## Running tests

The libraries target .NET 8, 9, 10 and 11, and every target framework is built. `dotnet test` and Visual Studio's Test
Explorer only run the net10.0 and net11.0 tests by default, so you need the .NET 10 runtime as well as the .NET 11
runtime that comes with the SDK. Visual Studio does not ask you to install the out-of-support .NET 8 and 9 runtimes.

To run the tests on every target framework, run this from the repository root in PowerShell 7:

```powershell
./test.ps1 -AllFrameworks
```

`test.ps1` builds the solution, installs a private copy of the .NET runtime for each target framework, plus the SDK
`global.json` selects, into a per-user folder (`%LOCALAPPDATA%\idunno.Security.Ssrf\test-runtimes` on Windows), and runs
every framework's tests with that copy. Nothing is installed machine-wide, and later runs update the private runtimes
to their latest patch. If an update can't be downloaded, the runtimes already in the folder are used, with a warning.

* With no switches, `test.ps1` runs a fast incremental build without analyzers, then the net10.0 and net11.0 tests.
* `-AllFrameworks` runs the tests on every target framework.
* `-Full` runs the clean, analyzer-enabled build and tests every target framework, matching CI. Use it before committing.

Logs, the build binary log, JUnit results and timings are kept under `TestResults/test-runs/`.

If you already have the runtimes installed, you can test every framework without the script by setting the
`TestAllTargetFrameworks` environment variable, or MSBuild property, to `true` for both the build and the test run.
Set `TestTargetFrameworks` to a semicolon-separated list, such as `net11.0`, to choose which frameworks are tested
instead. CI tests every framework.

## Issues

Issues will be marked stale after 14 days of inactivity, and closed 14 days after they have been marked stale.

_If an issue has been closed and you still feel it's relevant, feel a maintainer or and a comment to the closed issue._

## Pull requests

Pull Requests are the way concrete changes are made to the code, documentation, dependencies, and tools.

When creating a pull request please create an issue first, unless it's a simple change like a spelling correction.

* Setup your build environment
  * [Fork](https://docs.github.com/en/pull-requests/collaborating-with-pull-requests/working-with-forks/about-forks) the repo.
  * Build your fork.
  * [Branch](https://docs.github.com/en/pull-requests/collaborating-with-pull-requests/proposing-changes-to-your-work-with-pull-requests/about-branches) your fork.
* Making your code changes
  * Create an issue for the changes you want to make.
  * Add or change the code you want to add or change. Please add tests for the code you are adding or changing.
  * Build your code at the command line with `dotnet build`, this ensures all the code and documentation analyzers run.
  * [Test](https://learn.microsoft.com/en-us/dotnet/core/tools/dotnet-test)
  * [Commit](https://docs.github.com/en/pull-requests/committing-changes-to-your-project/creating-and-editing-commits/about-commits)
    your changes to your branch, with a meaningful commit message.
  * [Rebase](https://docs.github.com/en/get-started/using-git/about-git-rebase)
  * [Test](https://learn.microsoft.com/en-us/dotnet/core/tools/dotnet-test)
  * [Push](https://docs.github.com/en/get-started/using-git/pushing-commits-to-a-remote-repository) your commits to your fork.
  * Open a [pull request](https://docs.github.com/en/pull-requests/collaborating-with-pull-requests/proposing-changes-to-your-work-with-pull-requests/about-pull-requests).
  * Act on any comments in the pull request or associated issue.
  * Finally, hopefully, your pull request is merged into the main branch.

### Dependencies Upgrades

Dependencies in the libraries should only be altered by maintainers.
For security reasons, we will not accept PRs that alter our `Directory.Build.props` or `nuget.config` files.
If you feel dependencies need upgrading please file an issue.
