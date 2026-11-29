import { useEffect, useState } from "react";
import { motion } from "framer-motion";
import {
  Shield,
  Lock,
  KeyRound,
  Brain,
  CheckCircle2,
  AlertTriangle,
  Globe,
  Clock,
  LogOut,
  Trash2,
  Send,
  Eye,
  EyeOff,
  ExternalLink,
} from "lucide-react";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Button } from "@/components/ui/button";
import { isFirebaseConfigured } from "@/lib/firebase";
import { useAuth, AuthPersistenceMode, mapFirebaseAuthError } from "@/context/AuthContext";
import { useSelectedEndpoint } from "@/context/EndpointContext";
import {
  createSafeFirewallPolicy,
  OwnerAiSettingsRecord,
  OwnerTelegramSettingsRecord,
  saveOwnerAiSettings,
  saveOwnerTelegramSettings,
  SENTINEL_TELEGRAM_CHAT_URL,
  subscribeOwnerAiSettings,
  subscribeOwnerTelegramSettings,
} from "@/lib/sentinelFirebaseRepo";
import { useToast } from "@/hooks/use-toast";

const SettingsPage = () => {
  const {
    user,
    idleTimeoutMinutes,
    remainingIdleSeconds,
    persistenceMode,
    setIdleTimeoutMinutes,
    setPersistenceMode,
    changePassword,
    logout,
  } = useAuth();
  const { toast } = useToast();

  const [timezone, setTimezone] = useState(
    () => Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC"
  );

  // Password rotation state
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [changingPw, setChangingPw] = useState(false);

  // Private owner-only AI configuration (/users/{uid}/settings/ai)
  const [aiProvider, setAiProvider] = useState<"groq" | "openai" | "custom">("groq");
  const [aiApiKey, setAiApiKey] = useState("");
  const [aiModel, setAiModel] = useState("llama-3.3-70b-versatile");
  const [customBaseUrl, setCustomBaseUrl] = useState("");
  const [savedAiConfig, setSavedAiConfig] = useState<OwnerAiSettingsRecord | null>(null);
  const [testingAi, setTestingAi] = useState(false);
  const [savingAi, setSavingAi] = useState(false);
  const [aiTestResult, setAiTestResult] = useState<{ ok: boolean; msg: string } | null>(null);

  // Centralized Owner-Only Telegram Integration (/users/{uid}/settings/telegram)
  const { endpoints } = useSelectedEndpoint();
  const [tgBotToken, setTgBotToken] = useState("");
  const [tgChatId, setTgChatId] = useState("");
  const [tgIntervalSec, setTgIntervalSec] = useState("5");
  const [tgCaptureOnUnlock, setTgCaptureOnUnlock] = useState(true);
  const [showTgToken, setShowTgToken] = useState(false);
  const [savedTgConfig, setSavedTgConfig] = useState<OwnerTelegramSettingsRecord | null>(null);
  const [testingTg, setTestingTg] = useState(false);
  const [savingTg, setSavingTg] = useState(false);
  const [tgTestResult, setTgTestResult] = useState<{ ok: boolean; msg: string } | null>(null);

  useEffect(() => {
    if (!isFirebaseConfigured || !user?.uid) return;
    const u1 = subscribeOwnerAiSettings(user.uid, (cfg) => {
      setSavedAiConfig(cfg);
      if (cfg) {
        setAiProvider(cfg.provider);
        setAiApiKey(cfg.apiKey);
        setAiModel(cfg.model);
        setCustomBaseUrl(cfg.customBaseUrl || "");
      }
    });
    const u2 = subscribeOwnerTelegramSettings(user.uid, (cfg) => {
      setSavedTgConfig(cfg);
      if (cfg) {
        setTgBotToken(cfg.botToken);
        setTgChatId(cfg.chatId);
        setTgCaptureOnUnlock(cfg.captureOnUnlock);
        setTgIntervalSec(String(cfg.screenshotIntervalSeconds || 5));
      }
    });
    return () => {
      u1();
      u2();
    };
  }, [user?.uid]);

  const handlePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!currentPassword || newPassword.length < 8) {
      toast({
        title: "Validation error",
        description: "Enter your current password and a new password of at least 8 characters.",
        variant: "destructive",
      });
      return;
    }
    setChangingPw(true);
    try {
      await changePassword(currentPassword, newPassword);
      setCurrentPassword("");
      setNewPassword("");
      toast({
        title: "Password updated",
        description: "Your operator password was rotated successfully.",
      });
    } catch (err: unknown) {
      toast({
        title: "Password update failed",
        description: mapFirebaseAuthError(err),
        variant: "destructive",
      });
    } finally {
      setChangingPw(false);
    }
  };

  const resolveEndpointUrl = () => {
    if (aiProvider === "groq") return "https://api.groq.com/openai/v1/chat/completions";
    if (aiProvider === "openai") return "https://api.openai.com/v1/chat/completions";
    return customBaseUrl.trim();
  };

  const handleTestAi = async () => {
    const key = aiApiKey.trim();
    const url = resolveEndpointUrl();
    if (!key || !url) {
      setAiTestResult({ ok: false, msg: "API key and endpoint URL are required." });
      return;
    }
    setTestingAi(true);
    setAiTestResult(null);
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${key}`,
        },
        body: JSON.stringify({
          model: aiModel.trim() || (aiProvider === "groq" ? "llama-3.3-70b-versatile" : "gpt-4o-mini"),
          temperature: 0,
          max_tokens: 20,
          messages: [{ role: "user", content: "Reply with: OK" }],
        }),
      });
      const bodyText = await res.text();
      if (!res.ok) {
        setAiTestResult({
          ok: false,
          msg: `HTTP ${res.status}: ${bodyText.slice(0, 180)}`,
        });
        return;
      }
      setAiTestResult({
        ok: true,
        msg: `Connected cleanly to ${aiProvider.toUpperCase()} (${aiModel}).`,
      });
    } catch (err: unknown) {
      setAiTestResult({
        ok: false,
        msg: err instanceof Error ? err.message : "Network/CORS failure",
      });
    } finally {
      setTestingAi(false);
    }
  };

  const handleSaveAi = async () => {
    if (!user?.uid) return;
    setSavingAi(true);
    try {
      await saveOwnerAiSettings(user.uid, {
        provider: aiProvider,
        apiKey: aiApiKey.trim(),
        model: aiModel.trim() || (aiProvider === "groq" ? "llama-3.3-70b-versatile" : "gpt-4o-mini"),
        customBaseUrl: aiProvider === "custom" ? customBaseUrl.trim() : undefined,
      });
      toast({
        title: "Private AI settings saved",
        description: "Stored strictly in your private owner-only encrypted settings.",
      });
    } catch (err: unknown) {
      toast({
        title: "Save failed",
        description: err instanceof Error ? err.message : "Cloud security policy rejected write",
        variant: "destructive",
      });
    } finally {
      setSavingAi(false);
    }
  };

  const handleClearAi = async () => {
    if (!user?.uid) return;
    setSavingAi(true);
    try {
      await saveOwnerAiSettings(user.uid, null);
      setAiApiKey("");
      setAiTestResult(null);
      toast({ title: "AI key removed", description: "Private AI integration cleared from your profile." });
    } finally {
      setSavingAi(false);
    }
  };

  const keyPrefixMismatch = aiProvider === "groq" && aiApiKey.trim().startsWith("sk-");

  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h1 className="text-2xl font-bold text-foreground">Security &amp; Console Settings</h1>
        <p className="text-muted-foreground text-sm">
          Session hardening, auto-logout sleep timer, password rotation, and private AI integration
        </p>
      </div>

      {/* Session Security & Inactivity Timeout */}
      <motion.div
        initial={{ opacity: 0, y: 12 }}
        animate={{ opacity: 1, y: 0 }}
        className="cyber-border bg-card/80 backdrop-blur-sm rounded-xl p-6 space-y-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <Shield className="w-5 h-5 text-primary" />
            <div>
              <h2 className="text-lg font-semibold text-foreground">Session Security &amp; Inactivity Lock</h2>
              <p className="text-xs text-muted-foreground">
                Automatically expires your console session across tabs and after browser sleep
              </p>
            </div>
          </div>
          <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-primary/10 border border-primary/25 text-xs font-mono text-primary">
            <Clock className="w-3.5 h-3.5" />
            Expires in {Math.floor(remainingIdleSeconds / 60)}m {remainingIdleSeconds % 60}s
          </span>
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <div className="space-y-2">
            <Label htmlFor="idle-timeout-select">Inactivity Auto-Logout Timeout</Label>
            <select
              id="idle-timeout-select"
              value={idleTimeoutMinutes}
              onChange={(e) => setIdleTimeoutMinutes(Number(e.target.value))}
              className="w-full h-10 px-3 rounded-md border border-border bg-background text-sm text-foreground"
            >
              <option value={5}>5 minutes (Maximum Security)</option>
              <option value={15}>15 minutes (Recommended)</option>
              <option value={30}>30 minutes</option>
              <option value={60}>60 minutes</option>
            </select>
          </div>

          <div className="space-y-2">
            <Label htmlFor="persistence-select">Auth Token Persistence</Label>
            <select
              id="persistence-select"
              value={persistenceMode}
              onChange={(e) => void setPersistenceMode(e.target.value as AuthPersistenceMode)}
              className="w-full h-10 px-3 rounded-md border border-border bg-background text-sm text-foreground"
            >
              <option value="local">Standard (Local + idle timeout)</option>
              <option value="session">Strict Session-Only (clears on close)</option>
            </select>
          </div>
        </div>

        <div className="grid gap-3 sm:grid-cols-3 text-xs pt-1">
          <div className="p-3 rounded-lg bg-muted/40 border border-border/60">
            <p className="text-muted-foreground">Signed-in Operator</p>
            <p className="font-semibold text-foreground mt-1 truncate">{user?.email || user?.uid || "None"}</p>
          </div>
          <div className="p-3 rounded-lg bg-muted/40 border border-border/60">
            <p className="text-muted-foreground">Last Sign-In</p>
            <p className="font-mono text-foreground mt-1 truncate">
              {user?.metadata?.lastSignInTime
                ? new Date(user.metadata.lastSignInTime).toLocaleString()
                : "Current"}
            </p>
          </div>
          <div className="p-3 rounded-lg bg-muted/40 border border-border/60 flex items-center justify-between gap-2">
            <div>
              <p className="text-muted-foreground">Transport &amp; Headers</p>
              <p className="font-semibold text-success mt-1">HSTS · CSP · XFO DENY</p>
            </div>
            <Button size="sm" variant="outline" onClick={() => void logout()} className="gap-1.5 shrink-0">
              <LogOut className="w-3.5 h-3.5" />
              Lock Now
            </Button>
          </div>
        </div>
      </motion.div>

      {/* Password Rotation */}
      <motion.div
        initial={{ opacity: 0, y: 12 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.05 }}
        className="cyber-border bg-card/80 backdrop-blur-sm rounded-xl p-6 space-y-4"
      >
        <div className="flex items-center gap-3">
          <Lock className="w-5 h-5 text-primary" />
          <div>
            <h2 className="text-lg font-semibold text-foreground">Rotate Operator Password</h2>
            <p className="text-xs text-muted-foreground">
              Requires fresh re-authentication against your operator credentials before updating
            </p>
          </div>
        </div>

        <form onSubmit={handlePasswordChange} className="grid gap-3 sm:grid-cols-3 items-end">
          <div className="space-y-1.5">
            <Label htmlFor="cur-pw">Current Password</Label>
            <Input
              id="cur-pw"
              type="password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              placeholder="••••••••"
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="new-pw">New Password (8+ chars)</Label>
            <Input
              id="new-pw"
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder="New strong password"
            />
          </div>
          <Button type="submit" disabled={changingPw || !isFirebaseConfigured}>
            {changingPw ? "Updating..." : "Update Password"}
          </Button>
        </form>
      </motion.div>

      {/* Owner-Only Private AI Integration */}
      <motion.div
        initial={{ opacity: 0, y: 12 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.1 }}
        className="cyber-border bg-card/80 backdrop-blur-sm rounded-xl p-6 space-y-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-3">
            <Brain className="w-5 h-5 text-primary" />
            <div>
              <h2 className="text-lg font-semibold text-foreground">AI Analyst Provider (Private Owner-Only)</h2>
              <p className="text-xs text-muted-foreground">
                Stored privately under your authenticated operator profile — unreadable by endpoints or other users, never committed to code.
              </p>
            </div>
          </div>
          {savedAiConfig?.apiKey && (
            <span className="text-xs font-mono px-2.5 py-1 rounded-full bg-success/15 text-success border border-success/30">
              Configured ({savedAiConfig.provider})
            </span>
          )}
        </div>

        {keyPrefixMismatch && (
          <div className="flex items-start gap-2.5 p-3 rounded-lg bg-warning/15 border border-warning/30 text-xs">
            <AlertTriangle className="w-4 h-4 text-warning shrink-0 mt-0.5" />
            <p className="text-foreground">
              Official Groq API keys start with <code className="font-mono">gsk_...</code>. Keys starting with{" "}
              <code className="font-mono">sk-...</code> are typically OpenAI or custom proxy keys — switch Provider to{" "}
              <strong>OpenAI</strong> or click <strong>Test Connection</strong> to verify.
            </p>
          </div>
        )}

        <div className="grid gap-3 sm:grid-cols-2">
          <div className="space-y-1.5">
            <Label htmlFor="ai-provider">Provider</Label>
            <select
              id="ai-provider"
              value={aiProvider}
              onChange={(e) => {
                const next = e.target.value as "groq" | "openai" | "custom";
                setAiProvider(next);
                if (next === "groq") setAiModel("llama-3.3-70b-versatile");
                if (next === "openai") setAiModel("gpt-4o-mini");
              }}
              className="w-full h-10 px-3 rounded-md border border-border bg-background text-sm text-foreground"
            >
              <option value="groq">Groq API (api.groq.com)</option>
              <option value="openai">OpenAI API (api.openai.com)</option>
              <option value="custom">Custom OpenAI-Compatible URL</option>
            </select>
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="ai-model">Model</Label>
            <Input
              id="ai-model"
              value={aiModel}
              onChange={(e) => setAiModel(e.target.value)}
              placeholder="llama-3.3-70b-versatile"
            />
          </div>
        </div>

        {aiProvider === "custom" && (
          <div className="space-y-1.5">
            <Label htmlFor="ai-custom-url">Chat Completions URL</Label>
            <Input
              id="ai-custom-url"
              value={customBaseUrl}
              onChange={(e) => setCustomBaseUrl(e.target.value)}
              placeholder="https://api.example.com/v1/chat/completions"
            />
          </div>
        )}

        <div className="space-y-1.5">
          <Label htmlFor="ai-key">API Key</Label>
          <div className="relative">
            <KeyRound className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" />
            <Input
              id="ai-key"
              type="password"
              value={aiApiKey}
              onChange={(e) => setAiApiKey(e.target.value)}
              placeholder={aiProvider === "groq" ? "gsk_..." : "sk-..."}
              className="pl-9 font-mono text-xs"
            />
          </div>
        </div>

        {aiTestResult && (
          <div
            className={`flex items-center gap-2 p-3 rounded-lg text-xs border ${
              aiTestResult.ok
                ? "bg-success/10 border-success/30 text-success"
                : "bg-destructive/10 border-destructive/30 text-destructive"
            }`}
          >
            {aiTestResult.ok ? <CheckCircle2 className="w-4 h-4 shrink-0" /> : <AlertTriangle className="w-4 h-4 shrink-0" />}
            <span className="break-all">{aiTestResult.msg}</span>
          </div>
        )}

        <div className="flex flex-wrap gap-2">
          <Button type="button" variant="outline" onClick={handleTestAi} disabled={testingAi}>
            {testingAi ? "Testing..." : "Test Connection"}
          </Button>
          <Button type="button" onClick={handleSaveAi} disabled={savingAi || !isFirebaseConfigured}>
            {savingAi ? "Saving..." : "Save to Private Settings"}
          </Button>
          {savedAiConfig?.apiKey && (
            <Button type="button" variant="ghost" onClick={handleClearAi} disabled={savingAi} className="gap-1.5 text-destructive">
              <Trash2 className="w-3.5 h-3.5" />
              Remove Key
            </Button>
          )}
        </div>
      </motion.div>

      {/* Integrations — Centralized Telegram Bot (Configure Once) */}
      <motion.div
        id="telegram"
        initial={{ opacity: 0, y: 12 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.12 }}
        className="cyber-border bg-card/80 backdrop-blur-sm rounded-xl p-6 space-y-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-3">
            <Send className="w-5 h-5 text-primary" />
            <div>
              <h2 className="text-lg font-semibold text-foreground">
                Integrations · Telegram (Configure Once)
              </h2>
              <p className="text-xs text-muted-foreground">
                Shared securely across all authorized endpoints for Screen Monitoring screenshots and post-lock unlock alerts. Never exposed publicly.
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            {savedTgConfig?.botToken && savedTgConfig?.chatId ? (
              <span className="text-xs font-mono px-2.5 py-1 rounded-full bg-success/15 text-success border border-success/30">
                Configured (Chat ••••{savedTgConfig.chatId.slice(-4)})
              </span>
            ) : (
              <span className="text-xs font-mono px-2.5 py-1 rounded-full bg-warning/15 text-warning border border-warning/30">
                Not Configured
              </span>
            )}
            <a
              href={SENTINEL_TELEGRAM_CHAT_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
            >
              Open Bot <ExternalLink className="w-3 h-3" />
            </a>
          </div>
        </div>

        <div className="grid gap-3 sm:grid-cols-3">
          <div className="space-y-1.5 sm:col-span-1">
            <Label htmlFor="settings-tg-token">Bot Token</Label>
            <div className="relative">
              <KeyRound className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" />
              <Input
                id="settings-tg-token"
                type={showTgToken ? "text" : "password"}
                value={tgBotToken}
                onChange={(e) => setTgBotToken(e.target.value)}
                placeholder="123456:ABC-DEF..."
                className="pl-9 pr-9 font-mono text-xs"
              />
              <button
                type="button"
                onClick={() => setShowTgToken((v) => !v)}
                aria-label={showTgToken ? "Hide token" : "Show token"}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
              >
                {showTgToken ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
              </button>
            </div>
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="settings-tg-chat">Chat ID</Label>
            <Input
              id="settings-tg-chat"
              value={tgChatId}
              onChange={(e) => setTgChatId(e.target.value)}
              placeholder="Numeric Telegram Chat ID"
              className="font-mono text-xs"
            />
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="settings-tg-interval">Default Screenshot Interval (sec)</Label>
            <Input
              id="settings-tg-interval"
              type="number"
              min={3}
              max={300}
              value={tgIntervalSec}
              onChange={(e) => setTgIntervalSec(e.target.value)}
              className="font-mono text-xs"
            />
          </div>
        </div>

        <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
          <input
            type="checkbox"
            checked={tgCaptureOnUnlock}
            onChange={(e) => setTgCaptureOnUnlock(e.target.checked)}
            className="rounded border-border"
          />
          Include post-lock unlock alerts (3 photos on device unlock after admin lock)
        </label>

        {tgTestResult && (
          <div
            className={`flex items-center gap-2 p-3 rounded-lg text-xs border ${
              tgTestResult.ok
                ? "bg-success/10 border-success/30 text-success"
                : "bg-destructive/10 border-destructive/30 text-destructive"
            }`}
          >
            {tgTestResult.ok ? <CheckCircle2 className="w-4 h-4 shrink-0" /> : <AlertTriangle className="w-4 h-4 shrink-0" />}
            <span className="break-all">{tgTestResult.msg}</span>
          </div>
        )}

        <div className="flex flex-wrap gap-2">
          <Button
            type="button"
            variant="outline"
            disabled={testingTg}
            onClick={async () => {
              const tok = tgBotToken.trim();
              const cid = tgChatId.trim();
              if (!tok) {
                setTgTestResult({ ok: false, msg: "Enter your Telegram Bot Token first." });
                return;
              }
              setTestingTg(true);
              setTgTestResult(null);
              try {
                const meRes = await fetch(`https://api.telegram.org/bot${encodeURIComponent(tok)}/getMe`);
                const meJson = await meRes.json();
                if (!meRes.ok || !meJson?.ok) {
                  setTgTestResult({ ok: false, msg: meJson?.description || `Telegram HTTP ${meRes.status}` });
                  return;
                }
                const botUser = meJson.result?.username ? `@${meJson.result.username}` : "Bot";
                if (cid) {
                  const sendRes = await fetch(`https://api.telegram.org/bot${encodeURIComponent(tok)}/sendMessage`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                      chat_id: cid,
                      text: "Sentinel SOC Integration Test: Telegram connection verified for Screen Monitoring & Security Alerts.",
                    }),
                  });
                  const sendJson = await sendRes.json();
                  if (!sendRes.ok || !sendJson?.ok) {
                    setTgTestResult({ ok: false, msg: `${botUser} verified, but test message failed: ${sendJson?.description || sendRes.status}` });
                    return;
                  }
                  setTgTestResult({ ok: true, msg: `Verified ${botUser} and delivered test message to chat ${cid}.` });
                } else {
                  setTgTestResult({ ok: true, msg: `Verified bot ${botUser}. Enter Chat ID to test delivery.` });
                }
              } catch (err) {
                setTgTestResult({ ok: false, msg: err instanceof Error ? err.message : "Network error" });
              } finally {
                setTestingTg(false);
              }
            }}
          >
            {testingTg ? "Testing..." : "Test Connection & Send Message"}
          </Button>

          <Button
            type="button"
            disabled={savingTg || !isFirebaseConfigured}
            onClick={async () => {
              if (!user?.uid) return;
              const tok = tgBotToken.trim();
              const cid = tgChatId.trim();
              if (!tok || !cid) {
                toast({ title: "Incomplete Telegram Configuration", description: "Both Bot Token and Chat ID are required.", variant: "destructive" });
                return;
              }
              setSavingTg(true);
              try {
                const interval = Math.max(3, Math.min(300, Number(tgIntervalSec) || 5));
                await saveOwnerTelegramSettings(user.uid, {
                  botToken: tok,
                  chatId: cid,
                  captureOnUnlock: tgCaptureOnUnlock,
                  photoCount: 3,
                  screenshotIntervalSeconds: interval,
                });
                let synced = 0;
                for (const ep of endpoints.filter((e) => !e.revoked)) {
                  await createSafeFirewallPolicy({
                    ownerUid: user.uid,
                    endpointId: ep.endpointId,
                    action: "configure_telegram",
                    reason: "Sync centralized Telegram integration credentials",
                    ttlMinutes: 30,
                    captureUnlockPhotos: tgCaptureOnUnlock,
                    photoCount: 3,
                    telegramBotToken: tok,
                    telegramChatId: cid,
                  });
                  synced++;
                }
                toast({
                  title: "Telegram Integration Saved",
                  description: `Stored privately once and synced to ${synced} active endpoint(s).`,
                });
              } catch (err) {
                toast({ title: "Save failed", description: err instanceof Error ? err.message : "Error", variant: "destructive" });
              } finally {
                setSavingTg(false);
              }
            }}
          >
            {savingTg ? "Saving..." : "Save & Sync to Endpoints"}
          </Button>

          {savedTgConfig?.botToken && (
            <Button
              type="button"
              variant="ghost"
              disabled={savingTg}
              className="gap-1.5 text-destructive"
              onClick={async () => {
                if (!user?.uid) return;
                setSavingTg(true);
                try {
                  await saveOwnerTelegramSettings(user.uid, null);
                  setTgBotToken("");
                  setTgChatId("");
                  setTgTestResult(null);
                  toast({ title: "Telegram Integration Cleared", description: "Removed from private owner settings." });
                } finally {
                  setSavingTg(false);
                }
              }}
            >
              <Trash2 className="w-3.5 h-3.5" />
              Remove Integration
            </Button>
          )}
        </div>
      </motion.div>

      <motion.div
        initial={{ opacity: 0, y: 12 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.15 }}
        className="cyber-border bg-card/70 backdrop-blur-sm rounded-xl p-6 space-y-4"
      >
        <div className="flex items-center gap-3">
          <Globe className="w-5 h-5 text-primary" />
          <h2 className="text-lg font-semibold text-foreground">Display</h2>
        </div>

        <div className="space-y-2">
          <Label htmlFor="timezone-select" className="text-foreground">
            Browser Timezone
          </Label>
          <select
            id="timezone-select"
            value={timezone}
            onChange={(e) => setTimezone(e.target.value)}
            className="w-full max-w-xs px-3 py-2 rounded-md bg-background border border-border text-foreground text-sm"
          >
            <option value={timezone}>{timezone}</option>
            <option value="UTC">UTC</option>
          </select>
        </div>
      </motion.div>
    </div>
  );
};

export default SettingsPage;
