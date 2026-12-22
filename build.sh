#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

# Windows Installer limits major/minor to 255. Assembly versions reserve 65535.
if [[ $# -lt 1 || ! $1 =~ ^v(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,4})$ ]] ||
   (( BASH_REMATCH[1] > 255 || BASH_REMATCH[2] > 255 || BASH_REMATCH[3] > 65534 )); then
    echo "Expected vN.N.N with no leading zeros and a maximum of v255.255.65534." >&2
    exit 1
fi

version=${1#v}
stage=${2-all}
if [[ $# -gt 2 || ! $stage =~ ^(all|publish|package)$ ]]; then
    echo "Usage: bash build.sh vN.N.N [publish|package]" >&2
    exit 1
fi

# CI signs the published executables before packaging. Rebuilding would replace them.
if [[ $stage != package ]]; then
    for project in src-app/WindowsCredSync.csproj src-service/WindowsCredSync.Service.csproj; do
        dotnet publish "$project" -c Release --self-contained true -o publish \
            -p:Version="$version" -p:PublishSingleFile=true \
            -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true
    done
fi
if [[ $stage != publish ]]; then
    wixl --ext ui -a x64 -D Version="$version" -o "publish/WindowsCredSync-$1-win-x64.msi" src-installer/WindowsCredSync.wxs
fi
