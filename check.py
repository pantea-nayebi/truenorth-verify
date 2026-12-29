import sys
from verify import analyze

# Read the suspicious email, and its header if you give one:
#   python check.py                        (uses email.txt)
#   python check.py email.txt header.txt   (email and header)
filename = sys.argv[1] if len(sys.argv) > 1 else "email.txt"
with open(filename, encoding="utf-8") as f:
    email = f.read()

header = ""
if len(sys.argv) > 2:
    with open(sys.argv[2], encoding="utf-8") as f:
        header = f.read()

result = analyze(email, header)

print("=== Rule check ===")
for line in result["found"]:
    print(line)
if result["header"]:
    print("\n=== Where the email came from ===")
    for name, value in result["header"].items():
        print(f"{name}: {value}")
print("\n=== AI check ===")
if result["ai_source"]:
    print(f"(checked by {result['ai_source']})")
print(result["ai_answer"])
print(f"\nFINAL VERDICT: {result['final']}")
