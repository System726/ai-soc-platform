#!/bin/bash
# sync_results.sh - copy the AI results from the Wazuh VM every 5 seconds

VM="wazuh@192.168.56.2"                                   # who to connect to
REMOTE="/var/ossec/logs/ai-triage-results.jsonl"          # file on the VM
LOCAL="data/ai-triage-results.jsonl"                      # copy on the Mac

cd "$(dirname "$0")"          # run from the project folder, wherever you start it
echo "Syncing $REMOTE every 5 seconds... (Ctrl + C to stop)"

while true; do
    if ! rsync -q "$VM:$REMOTE" "$LOCAL"; then
        echo "$(date +%H:%M:%S) sync failed - is the VM running?"
    fi
    sleep 5
done