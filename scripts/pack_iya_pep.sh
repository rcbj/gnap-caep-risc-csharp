#!/bin/sh
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
#
# pack_iya_pep.sh <commit-file> <output-dir>
#
# Packs IyaSec.IyaPep from the iya-pep-csharp commit <commit-file> names into
# <output-dir>, the local source nuget.config maps IyaSec.IyaPep to. The pin is
# a full commit SHA, never a branch, so every image and every release builds the
# same PEP. The package's csproj is not packable; -p:IsPackable=true still packs
# it. The Dockerfile and publish.yml both run this.
set -eu
commit=$(tr -d ' \r\n' < "$1")
case "$commit" in
  *[!0-9a-f]*|"") echo "$1 must hold a full commit SHA, found '$commit'" >&2; exit 1 ;;
esac
if [ "${#commit}" -ne 40 ]; then
  echo "$1 must hold a full 40-character commit SHA, found '$commit'" >&2
  exit 1
fi
work=$(mktemp -d)
git clone --quiet https://github.com/rcbj/iya-pep-csharp.git "$work/iya-pep-csharp"
git -C "$work/iya-pep-csharp" checkout --quiet --detach "$commit"
dotnet pack "$work/iya-pep-csharp/src/IyaSec.IyaPep/IyaSec.IyaPep.csproj" -c Release -p:IsPackable=true -o "$2" --nologo
rm -rf "$work"
