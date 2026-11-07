import sys, re
sys.stdout.reconfigure(encoding='utf-8')

with open('app.py', 'r', encoding='utf-8') as f:
    content = f.read()

vars_found = set()
for m in re.finditer(r'os\.environ\.get\(["\']([\w_]+)', content):
    vars_found.add(m.group(1))

print("=== ENV VARS in app.py ===")
for v in sorted(vars_found):
    print(v)

print("\n=== ENV VARS in subdomain_finder.sh ===")
with open('scripts/subdomain_finder.sh', 'r', encoding='utf-8') as f:
    sh = f.read()
for m in re.finditer(r'\$\{?([\w_]+)', sh):
    if m.group(1).isupper():
        vars_found.add(m.group(1))
        print(m.group(1))

print("\n=== ENV VARS in docker-compose.yml ===")
with open('docker-compose.yml', 'r', encoding='utf-8') as f:
    dc = f.read()
for m in re.finditer(r'\$\{([\w_]+)', dc):
    print(m.group(1))
