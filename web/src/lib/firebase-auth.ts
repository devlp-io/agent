// Firebase Authentication client via Google Identity Toolkit REST API.
// Uses NEXT_PUBLIC_FIREBASE_API_KEY (safe public client key; never server secrets).

const FIREBASE_API_KEY = (process.env.NEXT_PUBLIC_FIREBASE_API_KEY ?? "").trim();
const REFRESH_KEY = "somscan_fb_refresh";

export function isFirebaseConfigured(): boolean {
  return FIREBASE_API_KEY.length > 0;
}

export interface FirebaseAuthResult {
  idToken: string;
  refreshToken: string;
  localId: string;
  email: string;
  displayName?: string;
}

async function fbPost<T>(endpoint: string, body: Record<string, unknown>): Promise<T> {
  if (!FIREBASE_API_KEY) {
    throw new Error("Firebase client API key is not configured");
  }
  const r = await fetch(
    `https://identitytoolkit.googleapis.com/v1/${endpoint}?key=${encodeURIComponent(FIREBASE_API_KEY)}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    },
  );
  const data = (await r.json()) as { error?: { message?: string } } & T;
  if (!r.ok) {
    const code = data?.error?.message ?? "AUTH_FAILED";
    throw new Error(mapFirebaseError(code));
  }
  return data;
}

function mapFirebaseError(code: string): string {
  if (code.includes("EMAIL_EXISTS")) return "An account with this email already exists";
  if (code.includes("INVALID_LOGIN_CREDENTIALS") || code.includes("INVALID_PASSWORD") || code.includes("EMAIL_NOT_FOUND")) {
    return "Incorrect email or password";
  }
  if (code.includes("WEAK_PASSWORD")) return "Password must be at least 6 characters";
  if (code.includes("TOO_MANY_ATTEMPTS")) return "Too many attempts; please try again later";
  if (code.includes("USER_DISABLED")) return "This account has been suspended";
  return code.replace(/_/g, " ");
}

export async function firebaseSignIn(email: string, password: string): Promise<FirebaseAuthResult> {
  const res = await fbPost<FirebaseAuthResult>("accounts:signInWithPassword", {
    email,
    password,
    returnSecureToken: true,
  });
  if (typeof window !== "undefined" && res.refreshToken) {
    localStorage.setItem(REFRESH_KEY, res.refreshToken);
  }
  return res;
}

export async function firebaseSignUp(email: string, password: string, displayName?: string): Promise<FirebaseAuthResult> {
  const res = await fbPost<FirebaseAuthResult>("accounts:signUp", {
    email,
    password,
    returnSecureToken: true,
  });
  if (displayName?.trim()) {
    await fbPost("accounts:update", {
      idToken: res.idToken,
      displayName: displayName.trim(),
      returnSecureToken: false,
    }).catch(() => {});
  }
  await firebaseSendVerification(res.idToken).catch(() => {});
  if (typeof window !== "undefined" && res.refreshToken) {
    localStorage.setItem(REFRESH_KEY, res.refreshToken);
  }
  return res;
}

export async function firebaseSendVerification(idToken: string): Promise<void> {
  await fbPost("accounts:sendOobCode", {
    requestType: "VERIFY_EMAIL",
    idToken,
  });
}

export async function firebaseSendPasswordReset(email: string): Promise<void> {
  await fbPost("accounts:sendOobCode", {
    requestType: "PASSWORD_RESET",
    email,
  });
}

export function clearFirebaseSession(): void {
  if (typeof window !== "undefined") {
    localStorage.removeItem(REFRESH_KEY);
  }
}

