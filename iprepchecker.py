import requests

# API key
API_KEY = "b364bd6f15ecb1d7f7e8c55f1eff218d2c8ce9bcedf56a4039d4071d2863dd29"
VT_URL = "https://www.virustotal.com/api/v3/ip_addresses/{}"

def check_ip(ip: str):
    headers = {"x-apikey": API_KEY}
    url = VT_URL.format(ip)
    resp = requests.get(url, headers=headers)

    if resp.status_code != 200:
        print(f"Error {resp.status_code}: {resp.text}")
        return

    data = resp.json()
    stats = data["data"]["attributes"]["last_analysis_stats"]
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless = stats.get("harmless", 0)
    undetected = stats.get("undetected", 0)

    print(f"\nIP: {ip}")
    print(f"Malicious: {malicious}, Suspicious: {suspicious}, Harmless: {harmless}, Undetected: {undetected}")
    print(f"VT link: https://www.virustotal.com/gui/ip-address/{ip}")

# Ask the user for input 
user_ip = input("Enter an IP address to check, danny aint shit either: ")
check_ip(user_ip)
