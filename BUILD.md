# Build and release Clutch Cred Sync

## Local builds

Run `dotnet run --project tests/SelectionTests.csproj` for deterministic checks without a Windows network.

On Ubuntu with the .NET 10 SDK and `wixl` with its UI extension, run `bash build.sh v1.2.3` to build both executables and an unsigned x64 MSI in `publish/`. The [build script](build.sh) validates tag and Windows Installer version limits.

## Releases

Push a version tag to trigger the [release workflow](.github/workflows/release.yml). Use a tag such as `v1.2.3` for a signed release or `v1.2.3-rc.1` for an unsigned prerelease. Use a new tag for each build. Windows Installer treats prereleases and their final release as the same numeric version.

Stable releases require [timestamped signatures](.github/workflows/sign.yml) on both executables and the MSI. Restrict the [signing environment](https://github.com/ClutchIndustries/windows-cred-sync/settings/environments) to release tags. The shared Entra app needs a [federated credential](https://docs.github.com/en/actions/reference/security/oidc#immutable-subject-claims) for this repository and environment, with [signing permission](https://learn.microsoft.com/en-us/azure/artifact-signing/tutorial-assign-roles) scoped to the certificate profile.
