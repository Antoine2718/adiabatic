#!/bin/sh
# Run once with the GitHub CLI after creating the repository.
for label in probe-idea oracle-hardening platform-darwin; do gh label create "$label" --force; done
gh label create "good first issue" --force
