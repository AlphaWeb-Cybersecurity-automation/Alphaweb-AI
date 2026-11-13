#!/bin/bash
target="${@: -1}"
args=("${@:1:$#-1}")
echo "$target" | dnsx "${args[@]}"
