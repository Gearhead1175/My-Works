#!/bin/bash
# This is a clean test file - safe to execute

echo "Hello, World!"
echo "This is a legitimate script"

# Normal process management
if [ -f "data.txt" ]; then
    cat data.txt
fi

exit 0
