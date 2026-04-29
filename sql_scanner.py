import requests
from bs4 import BeautifulSoup

# Step 1: SQL Injection Payloads (Database ko check karne ke liye)
payloads = ["'", '"', "''", "OR 1=1", "admin'--"]

def get_all_forms(url):
    """Website se saare input forms nikalta hai"""
    res = requests.get(url)
    soup = BeautifulSoup(res.content, "html.parser")
    return soup.find_all("form")

def scan_sql_injection(url):
    """Main function jo SQL Injection check karta hai"""
    forms = get_all_forms(url)
    report = f"[*] Found {len(forms)} forms on {url}\n"
    print(report)

    vulnerable = False
    for form in forms:
        # Form details nikalna
        details = {
            "action": form.attrs.get("action"),
            "method": form.attrs.get("method", "get").lower(),
            "inputs": []
        }
        for input_tag in form.find_all("input"):
            details["inputs"].append({
                "type": input_tag.attrs.get("type", "text"),
                "name": input_tag.attrs.get("name")
            })

        # Har payload ko test karna
        for p in payloads:
            data = {}
            for input_field in details["inputs"]:
                if input_field["type"] in ["text", "search"]:
                    data[input_field["name"]] = p
            
            # Request bhejna (GET ya POST)
            if details["method"] == "post":
                res = requests.post(url, data=data)
            else:
                res = requests.get(url, params=data)
            
            # Database errors check karna
            errors = [
                "quoted string not properly terminated", 
                "unclosed quotation mark", 
                "you have an error in your sql syntax"
            ]
            if any(error in res.text.lower() for error in errors):
                msg = f"[!] SQL Injection Vulnerability detected with payload: {p}\n"
                print(msg)
                report += msg
                vulnerable = True
                break
    
    if not vulnerable:
        report += "[+] No SQL Injection vulnerabilities found.\n"
        print("[+] No SQL Injection vulnerabilities found.")

    # Task Requirement: Results ko file mein save (log) karna
    with open("scan_results.txt", "w") as f:
        f.write(report)
    print("[*] Results saved to scan_results.txt")

if __name__ == "__main__":
    print("--- Syntecxhub SQL Injection Scanner ---")
    target_url = input("Enter URL to scan: ")
    scan_sql_injection(target_url)
