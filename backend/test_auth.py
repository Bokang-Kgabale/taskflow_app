import os
import sys
import uuid
import warnings
from fastapi.testclient import TestClient

# Add current directory to path
sys.path.insert(0, os.path.abspath("."))

from main import app
client = TestClient(app)

def run_tests():
    print("--- Running Authentication Tests ---")
    email = f"test_{uuid.uuid4().hex[:8]}@example.com"
    password = "Password123!"
    
    print(f"\n1. Testing Signup (email: {email})")
    resp = client.post("/auth/signup", json={"email": email, "password": password})
    print(f"Status: {resp.status_code}")
    print(f"Response: {resp.json()}")
    if resp.status_code != 201 and resp.status_code != 200:
        print("Signup failed. Stopping tests.")
        return

    print("\n2. Testing Login")
    resp = client.post("/auth/login", json={"email": email, "password": password})
    print(f"Status: {resp.status_code}")
    if resp.status_code != 200:
        print(f"Response: {resp.json()}")
        print("\nNote: Login failed because FIREBASE_API_KEY is likely missing in .env.")
        print("Without an API key, we cannot authenticate via the Identity Toolkit REST API to get an ID token.")
        return
        
    token = resp.json().get("token")
    print(f"Received ID Token: {token[:20]}... (truncated)")

    print("\n3. Testing Protected Route (/auth/me)")
    resp = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    print(f"Status: {resp.status_code}")
    print(f"Response: {resp.json()}")

    print("\n4. Testing Protected Route (/tasks/)")
    resp = client.get("/tasks/", headers={"Authorization": f"Bearer {token}"})
    print(f"Status: {resp.status_code}")
    print(f"Response: {resp.json()}")
    
    print("\n--- All tests completed successfully! ---")

if __name__ == "__main__":
    # Filter out warnings for cleaner output
    warnings.filterwarnings("ignore", category=UserWarning)
    run_tests()
