import os
from dotenv import load_dotenv
import requests

load_dotenv()

token = os.getenv('GITHUB_TOKEN')

print(f"Token present: {bool(token)}")

if token:
    print(f"Token length: {len(token)}")
    print(f"Token prefix: {token[:4]}...")
    
    headers = {"Authorization": f"token {token}"}
    try:
        r = requests.get("https://api.github.com/rate_limit", headers=headers)
        print(f"API Check Status: {r.status_code}")
        if r.status_code == 200:
            print("Rate Limit Info:", r.json()["rate"])
        else:
            print("API Check Triggered Error:", r.text)
    except Exception as e:
        print(f"Error checking API: {e}")
else:
    print("WARNING: GITHUB_TOKEN is MISSING in .env file.")
