import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import {
  browserLocalPersistence,
  browserSessionPersistence,
  createUserWithEmailAndPassword,
  EmailAuthProvider,
  onAuthStateChanged,
  reauthenticateWithCredential,
  setPersistence,
  signInWithEmailAndPassword,
  signOut,
  updatePassword,
  type User,
} from "firebase/auth";
import { auth, isFirebaseConfigured } from "@/lib/firebase";

const IDLE_TIMEOUT_KEY = "sentinel_idle_timeout_mins";
const LAST_ACTIVITY_KEY = "sentinel_last_activity_at";
const PERSISTENCE_KEY = "sentinel_auth_persistence";
const SESSION_EXPIRED_KEY = "sentinel_session_expired_reason";

export type AuthPersistenceMode = "local" | "session";

interface AuthContextValue {
  user: User | null;
  loading: boolean;
  isConfigured: boolean;
  idleTimeoutMinutes: number;
  remainingIdleSeconds: number;
  isIdleWarning: boolean;
  persistenceMode: AuthPersistenceMode;
  sessionExpiredReason: string | null;
  clearExpiredReason: () => void;
  setIdleTimeoutMinutes: (mins: number) => void;
  setPersistenceMode: (mode: AuthPersistenceMode) => Promise<void>;
  extendSession: () => void;
  signIn: (email: string, password: string, persistence?: AuthPersistenceMode) => Promise<User>;
  register: (email: string, password: string) => Promise<User>;
  changePassword: (currentPassword: string, newPassword: string) => Promise<void>;
  logout: (reason?: string) => Promise<void>;
}

const AuthContext = createContext<AuthContextValue>({
  user: null,
  loading: false,
  isConfigured: isFirebaseConfigured,
  idleTimeoutMinutes: 15,
  remainingIdleSeconds: 900,
  isIdleWarning: false,
  persistenceMode: "local",
  sessionExpiredReason: null,
  clearExpiredReason: () => {},
  setIdleTimeoutMinutes: () => {},
  setPersistenceMode: async () => {},
  extendSession: () => {},
  signIn: async () => {
    throw new Error("Firebase Authentication is not configured.");
  },
  register: async () => {
    throw new Error("Firebase Authentication is not configured.");
  },
  changePassword: async () => {
    throw new Error("Firebase Authentication is not configured.");
  },
  logout: async () => {},
});

export function mapFirebaseAuthError(err: unknown): string {
  const code =
    typeof err === "object" && err !== null && "code" in err
      ? String((err as { code?: string }).code)
      : "";

  switch (code) {
    case "auth/invalid-credential":
    case "auth/user-not-found":
    case "auth/wrong-password":
      return "Invalid email address or password.";
    case "auth/invalid-email":
      return "Please enter a valid email address.";
    case "auth/email-already-in-use":
      return "An account with this email already exists. Try signing in instead.";
    case "auth/weak-password":
      return "Password must be at least 6 characters (8+ recommended).";
    case "auth/requires-recent-login":
      return "Security check: please re-enter your current password to confirm this sensitive action.";
    case "auth/operation-not-allowed":
      return "Email/Password sign-in is not enabled in Firebase Console → Authentication → Sign-in method.";
    case "auth/configuration-not-found":
      return "Firebase Authentication is not initialized yet in Firebase Console (click Get Started under Authentication).";
    case "auth/unauthorized-domain":
      return `Domain ${window.location.hostname} is not listed in Firebase Console → Authentication → Settings → Authorized domains.`;
    case "auth/too-many-requests":
      return "Too many failed attempts. Please wait a moment and try again.";
    case "auth/network-request-failed":
      return "Network error while contacting Firebase Authentication. Check your internet connection.";
    case "auth/user-disabled":
      return "This operator account has been disabled.";
    default:
      return err instanceof Error ? err.message : "Authentication failed.";
  }
}

export const AuthProvider = ({ children }: { children: ReactNode }) => {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState<boolean>(isFirebaseConfigured && Boolean(auth));
  const [idleTimeoutMinutes, setIdleTimeoutState] = useState<number>(() => {
    const raw = Number(localStorage.getItem(IDLE_TIMEOUT_KEY));
    return [5, 15, 30, 60].includes(raw) ? raw : 15;
  });
  const [persistenceMode, setPersistenceState] = useState<AuthPersistenceMode>(() =>
    localStorage.getItem(PERSISTENCE_KEY) === "session" ? "session" : "local"
  );
  const [remainingIdleSeconds, setRemainingIdleSeconds] = useState<number>(idleTimeoutMinutes * 60);
  const [sessionExpiredReason, setSessionExpiredReason] = useState<string | null>(() =>
    sessionStorage.getItem(SESSION_EXPIRED_KEY)
  );
  const lastActivityRef = useRef<number>(Date.now());
  const loggingOutRef = useRef(false);

  const clearExpiredReason = useCallback(() => {
    sessionStorage.removeItem(SESSION_EXPIRED_KEY);
    setSessionExpiredReason(null);
  }, []);

  const recordActivity = useCallback(() => {
    const now = Date.now();
    lastActivityRef.current = now;
    try {
      localStorage.setItem(LAST_ACTIVITY_KEY, String(now));
    } catch {
      // Ignore storage quota issues
    }
  }, []);

  const logout = useCallback(async (reason?: string): Promise<void> => {
    if (loggingOutRef.current) return;
    loggingOutRef.current = true;
    try {
      localStorage.removeItem("sentinel_token");
      localStorage.removeItem("sentinel_role");
      localStorage.removeItem(LAST_ACTIVITY_KEY);
      sessionStorage.removeItem("sentinel_ai_session_key");
      if (reason) {
        sessionStorage.setItem(SESSION_EXPIRED_KEY, reason);
        setSessionExpiredReason(reason);
      }
      if (auth) {
        await signOut(auth);
      }
    } finally {
      loggingOutRef.current = false;
    }
  }, []);

  useEffect(() => {
    if (!isFirebaseConfigured || !auth) {
      setUser(null);
      setLoading(false);
      return;
    }

    const mode = localStorage.getItem(PERSISTENCE_KEY) === "session" ? browserSessionPersistence : browserLocalPersistence;
    setPersistence(auth, mode).catch(() => {
      // Fallback safely
    });

    const unsubscribe = onAuthStateChanged(auth, (firebaseUser) => {
      if (firebaseUser) {
        const storedLast = Number(localStorage.getItem(LAST_ACTIVITY_KEY) || "0");
        const timeoutMs =
          ([5, 15, 30, 60].includes(Number(localStorage.getItem(IDLE_TIMEOUT_KEY)))
            ? Number(localStorage.getItem(IDLE_TIMEOUT_KEY))
            : 15) *
          60 *
          1000;
        if (storedLast > 0 && Date.now() - storedLast > timeoutMs) {
          void logout("idle_timeout");
          setUser(null);
          setLoading(false);
          return;
        }
        recordActivity();
      }
      setUser(firebaseUser);
      setLoading(false);
    });

    return () => unsubscribe();
  }, [logout, recordActivity]);

  // Real DOM inactivity tracker + cross-tab sleep wake check
  useEffect(() => {
    if (!user) return;

    const timeoutMs = idleTimeoutMinutes * 60 * 1000;
    const onUserAction = () => {
      // Only auto-reset silently while outside the final 60s warning window so warning requires explicit action
      const elapsed = Date.now() - lastActivityRef.current;
      if (elapsed < timeoutMs - 60_000) {
        recordActivity();
      }
    };

    const onStorage = (e: StorageEvent) => {
      if (e.key === LAST_ACTIVITY_KEY && e.newValue) {
        const ts = Number(e.newValue);
        if (Number.isFinite(ts) && ts > lastActivityRef.current) {
          lastActivityRef.current = ts;
        }
      }
    };

    const events: (keyof WindowEventMap)[] = ["mousedown", "keydown", "scroll", "touchstart"];
    events.forEach((ev) => window.addEventListener(ev, onUserAction, { passive: true }));
    window.addEventListener("storage", onStorage);

    const timer = window.setInterval(() => {
      const storedTs = Number(localStorage.getItem(LAST_ACTIVITY_KEY) || "0");
      const latest = Math.max(lastActivityRef.current, storedTs);
      const remainingMs = Math.max(0, timeoutMs - (Date.now() - latest));
      setRemainingIdleSeconds(Math.ceil(remainingMs / 1000));
      if (remainingMs <= 0) {
        void logout("idle_timeout");
      }
    }, 1000);

    return () => {
      events.forEach((ev) => window.removeEventListener(ev, onUserAction));
      window.removeEventListener("storage", onStorage);
      window.clearInterval(timer);
    };
  }, [user, idleTimeoutMinutes, logout, recordActivity]);

  const setIdleTimeoutMinutes = (mins: number) => {
    const safe = [5, 15, 30, 60].includes(mins) ? mins : 15;
    localStorage.setItem(IDLE_TIMEOUT_KEY, String(safe));
    setIdleTimeoutState(safe);
    recordActivity();
    setRemainingIdleSeconds(safe * 60);
  };

  const setPersistenceMode = async (mode: AuthPersistenceMode): Promise<void> => {
    localStorage.setItem(PERSISTENCE_KEY, mode);
    setPersistenceState(mode);
    if (auth) {
      await setPersistence(
        auth,
        mode === "session" ? browserSessionPersistence : browserLocalPersistence
      );
    }
  };

  const extendSession = () => {
    recordActivity();
    setRemainingIdleSeconds(idleTimeoutMinutes * 60);
  };

  const signIn = async (
    email: string,
    password: string,
    persistence?: AuthPersistenceMode
  ): Promise<User> => {
    if (!isFirebaseConfigured || !auth) {
      throw new Error("Firebase Authentication is not configured for this deployment.");
    }
    const mode = persistence ?? persistenceMode;
    localStorage.setItem(PERSISTENCE_KEY, mode);
    setPersistenceState(mode);
    await setPersistence(
      auth,
      mode === "session" ? browserSessionPersistence : browserLocalPersistence
    );
    clearExpiredReason();
    const cred = await signInWithEmailAndPassword(auth, email.trim(), password);
    recordActivity();
    return cred.user;
  };

  const register = async (email: string, password: string): Promise<User> => {
    if (!isFirebaseConfigured || !auth) {
      throw new Error("Firebase Authentication is not configured for this deployment.");
    }
    clearExpiredReason();
    const cred = await createUserWithEmailAndPassword(auth, email.trim(), password);
    recordActivity();
    return cred.user;
  };

  const changePassword = async (currentPassword: string, newPassword: string): Promise<void> => {
    if (!auth?.currentUser || !auth.currentUser.email) {
      throw new Error("Active email-authenticated session is required.");
    }
    const cred = EmailAuthProvider.credential(auth.currentUser.email, currentPassword);
    await reauthenticateWithCredential(auth.currentUser, cred);
    await updatePassword(auth.currentUser, newPassword);
    recordActivity();
  };

  const isIdleWarning = Boolean(user) && remainingIdleSeconds > 0 && remainingIdleSeconds <= 60;

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        isConfigured: isFirebaseConfigured,
        idleTimeoutMinutes,
        remainingIdleSeconds,
        isIdleWarning,
        persistenceMode,
        sessionExpiredReason,
        clearExpiredReason,
        setIdleTimeoutMinutes,
        setPersistenceMode,
        extendSession,
        signIn,
        register,
        changePassword,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => useContext(AuthContext);
