import sys
from verify import analyze

# Read the suspicious email from a file
# (you can give another file name: python check.py other-email.txt)
filename = sys.argv[1] if len(sys.argv) > 1 else "email.txt"
with open(filename, encoding="utf-8") as f:
    email = f.read()

result = analyze(email)

print("=== Rule check ===")
for line in result["found"]:
    print(line)
print("\n=== AI check ===")
if result["ai_source"]:
    print(f"(checked by {result['ai_source']})")
print(result["ai_answer"])
print(f"\nFINAL VERDICT: {result['final']}")
