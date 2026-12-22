#!/usr/bin/env bash
# Atomic test - rule 9eb09420-9fe8-40ff-ac77-dc64c67ea99b
#   "Request-Capture Service URL on a Command Line (Linux)"
#
# The URL is an argument of true, so no request is sent.
set -u
/usr/bin/env true https://webhook.site/rustinel-atomic
exit 0
