import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { motion } from "framer-motion";
import { Brain, Send, Sparkles, AlertTriangle, Shield, Lightbulb, Settings, Cpu } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useAuth } from "@/context/AuthContext";
import { useSelectedEndpoint } from "@/context/EndpointContext";
import { isFirebaseConfigured } from "@/lib/firebase";
import {
  EndpointAlertRecord,
  FirewallPolicyAck,
  OwnerAiSettingsRecord,
  subscribeEndpointAlerts,
  subscribeOwnerAiSettings,
  subscribePolicyAcks,
} from "@/lib/sentinelFirebaseRepo";
import { EndpointSelectorBar } from "@/components/dashboard/EndpointSelectorBar";
import { cn } from "@/lib/utils";

interface Message {
  id: string;
  role: "user" | "assistant";
  content: string;
  timestamp: string;
}

const quickActions = [
  { id: "endpoints", label: "Endpoint summary", icon: Lightbulb },
  { id: "connections", label: "Active network connections", icon: Sparkles },
  { id: "sensors", label: "Camera, mic & battery sensors", icon: Cpu },
  { id: "alerts", label: "Security alerts & firewall", icon: AlertTriangle },
];

const GREETING_REGEX = /^(hi+|hello+|hey+|good\s*(morning|afternoon|evening)|yo|hii+|hola|vanakkam|namaste|how\s+are\s+you|what'?s\s+up|thanks|thank\s+you|ok|okay|help|\?)[\s!.,?]*$/i;

const AIAnalystPage = () => {
  const { user } = useAuth();
  const { endpoints, selectedEndpoint } = useSelectedEndpoint();

  const [alerts, setAlerts] = useState<EndpointAlertRecord[]>([]);
  const [acks, setAcks] = useState<FirewallPolicyAck[]>([]);
  const [aiConfig, setAiConfig] = useState<OwnerAiSettingsRecord | null>(null);
  const [isSending, setIsSending] = useState(false);

  const [messages, setMessages] = useState<Message[]>([
    {
      id: "welcome",
      role: "assistant",
      content:
        "Hello! I'm Sentinel SOC Analyst, scoped to your live Firestore endpoints, hardware sensors, TCP sockets, and security alerts. Say hi, ask a general security question, or tap any quick check below.",
      timestamp: new Date().toLocaleTimeString(),
    },
  ]);
  const [input, setInput] = useState("");

  useEffect(() => {
    if (!isFirebaseConfigured || !user?.uid) {
      setAiConfig(null);
      return;
    }
    return subscribeOwnerAiSettings(user.uid, setAiConfig);
  }, [user?.uid]);

  useEffect(() => {
    if (!isFirebaseConfigured || !user?.uid || !selectedEndpoint) {
      setAlerts([]);
      setAcks([]);
      return;
    }
    const u1 = subscribeEndpointAlerts(user.uid, selectedEndpoint.endpointId, setAlerts);
    const u2 = subscribePolicyAcks(user.uid, selectedEndpoint.endpointId, setAcks);
    return () => {
      u1();
      u2();
    };
  }, [user?.uid, selectedEndpoint]);

  const buildGroundedContext = () => ({
    selectedEndpoint: selectedEndpoint
      ? {
          hostname: selectedEndpoint.hostname,
          status: selectedEndpoint.computedStatus,
          osVersion: selectedEndpoint.osVersion,
          agentVersion: selectedEndpoint.agentVersion,
          firewallEnabled: selectedEndpoint.firewallEnabled,
          sensors: selectedEndpoint.deviceSensors || null,
          metrics: selectedEndpoint.latestMetrics || null,
          activeConnections: (selectedEndpoint.activeConnections || []).slice(0, 20),
        }
      : null,
    fleetSummary: endpoints.map((e) => ({
      hostname: e.hostname,
      status: e.computedStatus,
      osVersion: e.osVersion,
      sockets: (e.activeConnections || []).length,
    })),
    alertsForSelected: alerts.slice(0, 15).map((a) => ({
      ruleId: a.ruleId,
      severity: a.severity,
      reason: a.reason,
      status: a.status,
      eventTime: a.eventTime.toISOString(),
    })),
    recentPolicyAcksForSelected: acks.slice(0, 10).map((a) => ({
      policyId: a.policyId,
      state: a.state,
      message: a.message,
    })),
  });

  const buildConversationalOfflineReply = (question: string): string => {
    const q = question.trim().toLowerCase();
    const onlineCount = endpoints.filter((e) => e.computedStatus === "online").length;

    if (GREETING_REGEX.test(q)) {
      if (q.startsWith("thank")) {
        return "You're welcome! Let me know whenever you want to inspect an endpoint, check sensors, or review active traffic.";
      }
      if (q === "help" || q === "?") {
        return [
          "Here is what I can inspect for you right now:",
          "• Endpoint summary (CPU, RAM, disk, online status)",
          "• Active network connections (apps, PIDs, destination IPs/domains)",
          "• Live sensors (battery, camera in-use, mic in-use, location)",
          "• Security alerts & firewall acknowledgements",
          "\nTo enable full generative AI conversations with Groq/OpenAI, add your API key privately under Settings.",
        ].join("\n");
      }
      return `Hello! I'm online and tracking ${onlineCount}/${endpoints.length} active endpoint(s)${selectedEndpoint ? ` (currently focused on ${selectedEndpoint.hostname})` : ""}. How can I help you investigate today?`;
    }

    if (!selectedEndpoint) {
      return "No endpoints are enrolled yet. Open Connect Endpoint to download and enroll Windows or Android devices.";
    }

    if (q.includes("sensor") || q.includes("camera") || q.includes("mic") || q.includes("battery") || q.includes("location")) {
      const s = selectedEndpoint.deviceSensors;
      if (!s) {
        return `${selectedEndpoint.hostname} has not reported hardware sensor fields yet (requires Windows/Android agent v1.1.0+).`;
      }
      return [
        `Hardware Sensors for ${selectedEndpoint.hostname}:`,
        `• Battery: ${s.batteryPercent != null ? `${s.batteryPercent}% (${s.isCharging ? "Charging" : "On Battery"})` : s.powerSource || "Unknown"}`,
        `• Camera: ${s.cameraInUse ? `IN USE by ${s.cameraApp || "active process"}` : "Idle / Off"}`,
        `• Microphone: ${s.microphoneInUse ? `IN USE by ${s.microphoneApp || "active process"}` : "Idle / Off"}`,
        `• Location: ${s.locationStatus || "Unknown"}`,
      ].join("\n");
    }

    if (q.includes("connection") || q.includes("network") || q.includes("traffic") || q.includes("socket") || q.includes("domain") || q.includes("ip")) {
      const conns = selectedEndpoint.activeConnections || [];
      if (conns.length === 0) {
        return `No active TCP connections were reported in the latest heartbeat for ${selectedEndpoint.hostname}.`;
      }
      const lines = conns.slice(0, 15).map(
        (c) => `• ${c.processName || "proc"}${c.processId ? ` (${c.processId})` : ""} → ${c.remoteHost || c.remoteAddress}:${c.remotePort} [${c.state}]`
      );
      return `Active TCP connections on ${selectedEndpoint.hostname} (${conns.length} total):\n\n${lines.join("\n")}`;
    }

    if (q.includes("alert") || q.includes("threat") || q.includes("firewall") || q.includes("policy")) {
      const alertPart =
        alerts.length === 0
          ? `Alerts on ${selectedEndpoint.hostname}: None recorded.`
          : `Alerts (${alerts.length}):\n` +
            alerts.slice(0, 8).map((a) => `• [${a.severity.toUpperCase()}] ${a.ruleId}: ${a.reason}`).join("\n");
      const ackPart =
        acks.length === 0
          ? "Policy ACKs: None recorded yet."
          : `Recent Firewall/Control ACKs:\n` +
            acks.slice(0, 5).map((a) => `• ${a.policyId}: [${a.state.toUpperCase()}] ${a.message}`).join("\n");
      return `Firewall: ${selectedEndpoint.firewallEnabled ? "ENABLED" : "OFF/SANDBOXED"}\n${alertPart}\n\n${ackPart}`;
    }

    if (q.includes("summary") || q.includes("endpoint") || q.includes("health") || q.includes("status") || q.includes(selectedEndpoint.hostname.toLowerCase())) {
      const m = selectedEndpoint.latestMetrics;
      return [
        `Selected Endpoint: ${selectedEndpoint.hostname} (${selectedEndpoint.computedStatus.toUpperCase()})`,
        `OS: ${selectedEndpoint.osVersion} | Agent: v${selectedEndpoint.agentVersion}`,
        `CPU: ${m?.cpuPercent?.toFixed(1) ?? "—"}% | RAM: ${m?.memoryPercent?.toFixed(1) ?? "—"}% | Disk: ${m?.diskPercent?.toFixed(1) ?? "—"}%`,
        `TCP Sockets: ${(selectedEndpoint.activeConnections || []).length} | Alerts: ${alerts.length}`,
      ].join("\n");
    }

    return `I'm currently in Local Telemetry mode focused on ${selectedEndpoint.hostname} (${selectedEndpoint.computedStatus.toUpperCase()}). Ask specifically about endpoint summary, TCP connections, camera/mic/battery sensors, or alerts — or configure a Groq API key in Settings for general LLM Q&A.`;
  };

  const handleSend = async (text: string) => {
    const trimmed = text.trim();
    if (!trimmed || isSending) return;
    const nowStr = new Date().toLocaleTimeString();

    const userMsg: Message = {
      id: `${Date.now()}-u`,
      role: "user",
      content: trimmed,
      timestamp: nowStr,
    };
    setMessages((prev) => [...prev, userMsg]);
    setInput("");

    if (!aiConfig?.apiKey?.trim()) {
      setMessages((prev) => [
        ...prev,
        {
          id: `${Date.now()}-local`,
          role: "assistant",
          content: buildConversationalOfflineReply(trimmed),
          timestamp: new Date().toLocaleTimeString(),
        },
      ]);
      return;
    }

    setIsSending(true);
    try {
      const endpointUrl =
        aiConfig.provider === "groq"
          ? "https://api.groq.com/openai/v1/chat/completions"
          : aiConfig.provider === "openai"
            ? "https://api.openai.com/v1/chat/completions"
            : aiConfig.customBaseUrl || "";
      const model =
        aiConfig.model ||
        (aiConfig.provider === "groq" ? "llama-3.3-70b-versatile" : "gpt-4o-mini");

      const historyTurns = messages.slice(-6).map((m) => ({
        role: m.role,
        content: m.content,
      }));

      const res = await fetch(endpointUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${aiConfig.apiKey.trim()}`,
        },
        body: JSON.stringify({
          model,
          temperature: 0.3,
          messages: [
            {
              role: "system",
              content:
                "You are Sentinel SOC Analyst, a concise, helpful cybersecurity assistant. For casual greetings (like hi/hello), respond politely and briefly without dumping raw JSON. Whenever the user asks about their machines, telemetry, traffic, sensors, firewall, or alerts, answer strictly using the LIVE TELEMETRY CONTEXT below and never fabricate IPs, events, or metrics.",
            },
            {
              role: "system",
              content: `LIVE TELEMETRY CONTEXT:\n${JSON.stringify(buildGroundedContext())}`,
            },
            ...historyTurns,
            { role: "user", content: trimmed },
          ],
        }),
      });

      if (!res.ok) {
        const errBody = await res.text();
        throw new Error(`HTTP ${res.status}: ${errBody.slice(0, 180)}`);
      }

      const data = (await res.json()) as {
        choices?: { message?: { content?: string } }[];
      };
      const content = data.choices?.[0]?.message?.content || "Empty response from LLM.";

      setMessages((prev) => [
        ...prev,
        {
          id: `${Date.now()}-llm`,
          role: "assistant",
          content,
          timestamp: new Date().toLocaleTimeString(),
        },
      ]);
    } catch (err: unknown) {
      const errMsg = err instanceof Error ? err.message : "Request failed";
      setMessages((prev) => [
        ...prev,
        {
          id: `${Date.now()}-fallback`,
          role: "assistant",
          content: `Configured ${aiConfig.provider.toUpperCase()} API failed (${errMsg}). Check or test your key in Settings.\n\nFallback response:\n${buildConversationalOfflineReply(trimmed)}`,
          timestamp: new Date().toLocaleTimeString(),
        },
      ]);
    } finally {
      setIsSending(false);
    }
  };

  const hasSavedLlm = Boolean(aiConfig?.apiKey?.trim());

  return (
    <div className="flex flex-col h-[calc(100vh-10rem)] gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-foreground flex items-center gap-3">
            <Brain className="w-7 h-7 text-primary" />
            SOC Telemetry &amp; AI Analyst
          </h1>
          <p className="text-muted-foreground text-sm">
            Scoped to {selectedEndpoint ? selectedEndpoint.hostname : `${endpoints.length} endpoint(s)`} ·{" "}
            {hasSavedLlm
              ? `${aiConfig?.provider.toUpperCase()} (${aiConfig?.model}) active`
              : "Conversational Local Telemetry Mode"}
          </p>
        </div>

        <Button asChild size="sm" variant="outline">
          <Link to="/dashboard/settings" className="gap-1.5 text-xs">
            <Settings className="w-3.5 h-3.5" />
            {hasSavedLlm ? "AI Key Configured" : "Configure Groq / LLM Key"}
          </Link>
        </Button>
      </div>

      <EndpointSelectorBar contextLabel="AI Analyst" />

      <div className="flex-1 cyber-border bg-card/80 backdrop-blur-sm rounded-xl overflow-hidden flex flex-col">
        <div className="flex-1 overflow-y-auto p-4 space-y-4">
          {messages.map((message, index) => (
            <motion.div
              key={message.id}
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ delay: index * 0.03 }}
              className={cn(
                "flex gap-3",
                message.role === "user" ? "justify-end" : "justify-start"
              )}
            >
              {message.role === "assistant" && (
                <div className="w-8 h-8 rounded-lg bg-primary/10 border border-primary/20 flex items-center justify-center flex-shrink-0">
                  <Brain className="w-4 h-4 text-primary" />
                </div>
              )}
              <div
                className={cn(
                  "max-w-[75%] rounded-lg p-4",
                  message.role === "user"
                    ? "bg-primary text-primary-foreground"
                    : "bg-muted/60 text-foreground text-sm"
                )}
              >
                <p className="whitespace-pre-wrap leading-relaxed">{message.content}</p>
                <span className="text-xs opacity-60 mt-2 block">{message.timestamp}</span>
              </div>
            </motion.div>
          ))}
        </div>

        <div className="px-4 py-3 border-t border-border">
          <div className="flex gap-2 flex-wrap">
            {quickActions.map((action) => (
              <Button
                key={action.id}
                variant="outline"
                size="sm"
                onClick={() => handleSend(`Analyze ${action.label}`)}
                className="gap-2 text-xs"
              >
                <action.icon className="w-3 h-3" />
                {action.label}
              </Button>
            ))}
            <Button
              variant="outline"
              size="sm"
              onClick={() => handleSend("Analyze Firewall & policy status")}
              className="gap-2 text-xs"
            >
              <Shield className="w-3 h-3" />
              Firewall &amp; ACKs
            </Button>
          </div>
        </div>

        <div className="p-4 border-t border-border bg-card/60">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void handleSend(input);
            }}
            className="flex gap-3"
          >
            <Input
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Say hello or ask about this endpoint's connections, sensors, alerts, or firewall..."
              className="flex-1 bg-background/60"
            />
            <Button type="submit" disabled={isSending} className="gap-2">
              <Send className="w-4 h-4" />
              {isSending ? "Analyzing..." : "Send"}
            </Button>
          </form>
        </div>
      </div>
    </div>
  );
};

export default AIAnalystPage;
