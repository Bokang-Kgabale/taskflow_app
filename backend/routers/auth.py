"""
routers/auth.py
---------------
Router for /auth endpoints.
Implements login, signup, profile retrieval, and logout.
"""

import os
import json
import urllib.request
import urllib.error

from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel
from firebase_admin import auth as firebase_auth

from core.security import get_current_user

router = APIRouter(prefix="/auth", tags=["auth"])

# ── Request / Response schemas ────────────────────────────────────────────────

class LoginRequest(BaseModel):
    email: str
    password: str

class TokenResponse(BaseModel):
    uid: str
    email: str
    token: str

class UserProfileResponse(BaseModel):
    uid: str
    email: str
    display_name: str | None = None

# ── Endpoints ─────────────────────────────────────────────────────────────────

@router.post("/login", response_model=TokenResponse, summary="Log in with email & password")
async def login(body: LoginRequest):
    """
    Logs in a user by verifying credentials with the Firebase Identity Toolkit REST API.
    Returns the user's UID, email, and a valid Firebase ID token.
    """
    api_key = os.getenv("FIREBASE_API_KEY")
    if not api_key:
        raise HTTPException(status_code=500, detail="FIREBASE_API_KEY not configured.")
        
    url = f"https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key={api_key}"
    data = json.dumps({
        "email": body.email, 
        "password": body.password, 
        "returnSecureToken": True
    }).encode("utf-8")
    
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as response:
            resp_data = json.loads(response.read().decode())
            return TokenResponse(
                uid=resp_data["localId"], 
                email=resp_data["email"], 
                token=resp_data["idToken"]
            )
    except urllib.error.HTTPError as e:
        raise HTTPException(status_code=401, detail="Invalid email or password")


@router.post("/signup", status_code=201, summary="Register a new user")
async def signup(body: LoginRequest):
    """
    Registers a new user using Firebase Admin SDK.
    """
    try:
        user = firebase_auth.create_user(email=body.email, password=body.password)
        return {"uid": user.uid, "email": user.email, "message": "User created successfully."}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/me", response_model=UserProfileResponse, summary="Get current user profile")
async def get_me(decoded_token: dict = Depends(get_current_user)):
    """
    Retrieves the current user's profile using their verified token.
    """
    uid = decoded_token.get("uid")
    email = decoded_token.get("email")
    return UserProfileResponse(uid=uid, email=email)


@router.post("/logout", summary="Log out current user")
async def logout(decoded_token: dict = Depends(get_current_user)):
    """
    Logs out the user by revoking all of their Firebase tokens.
    """
    uid = decoded_token.get("uid")
    try:
        firebase_auth.revoke_refresh_tokens(uid)
        return {"message": "User logged out. Tokens revoked successfully."}
    except Exception as e:
        raise HTTPException(status_code=500, detail="Failed to revoke tokens.")
