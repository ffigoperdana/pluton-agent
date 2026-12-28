#!/bin/sh
# Starts the unmodified official Node.js with the private C library beside it.
# The library path is an argument of the loader, not an environment variable, so
# database clients, hooks and other children keep using the host's own libraries.
runtime=$(/bin/readlink -f -- "$0") || exit 127
runtime=${runtime%/bin/node}
exec "$runtime/lib/ld-linux-x86-64.so.2" --inhibit-cache --library-path "$runtime/lib" "$runtime/libexec/node" "$@"
