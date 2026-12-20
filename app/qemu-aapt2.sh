#!/usr/bin/env bash
# Run the x86_64 Android build-tools aapt2 on an arm64 host through qemu-user.
exec /usr/bin/qemu-x86_64-static -L /lib/x86_64-linux-gnu \
    /opt/android-sdk/build-tools/37.0.0/aapt2 "$@"
