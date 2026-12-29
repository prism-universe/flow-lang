import json
import sys

args = json.loads(sys.stdin.read())
text = str(args[0])
print(json.dumps(f"py:{text.upper()}:{len(text)}"))
