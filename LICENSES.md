# Licensing and external material

This repository contains material with different licensing boundaries.

- `linux-6.8/` is a modified Linux 6.8 source tree.  Its licensing terms are
  in [`linux-6.8/COPYING`](linux-6.8/COPYING), including the kernel's
  GPL-2.0-only default and per-file SPDX exceptions.
- `bench/` contains artifact-specific runners, validators, configuration, and
  small patches.  No separate redistribution license is granted for those
  project-specific files.
- `bench/dependencies/versions.env` pins third-party projects that are fetched
  only when the setup script is run.  They are not vendored in this snapshot
  and remain governed by the license files in their respective upstream
  repositories.
- SPEC CPU2017 media, source, harness, inputs, and validation data are not
  included or downloaded.  Re-running that part of the evaluation requires a
  separately licensed installation as described in
  [the SPEC CPU2017 setup guide](bench/README.md#spec-cpu2017).
