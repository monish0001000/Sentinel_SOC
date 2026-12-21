import { useEffect, useState } from "react";
import {
  Megaphone,
  MessageSquare,
  Image as ImageIcon,
  Volume2,
  Video,
  Send,
  XCircle,
  Upload,
  CheckCircle2,
  Clock,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useToast } from "@/hooks/use-toast";
import { cn } from "@/lib/utils";
import {
  AdminBroadcastMediaType,
  AdminBroadcastRecord,
  dismissAdminBroadcast,
  sendAdminBroadcast,
  subscribeAdminBroadcast,
} from "@/lib/sentinelFirebaseRepo";

interface AdminBroadcastCardProps {
  ownerUid: string | undefined;
  endpointId: string;
  hostname: string;
  disabled?: boolean;
}

const MAX_INLINE_BYTES = 650 * 1024; // ~650 KB inline base64 fits safely in 1 MiB Firestore doc

function fileToBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const res = String(reader.result || "");
      const comma = res.indexOf(",");
      resolve(comma >= 0 ? res.slice(comma + 1) : res);
    };
    reader.onerror = () => reject(reader.error || new Error("Failed reading file"));
    reader.readAsDataURL(file);
  });
}

export function AdminBroadcastCard({
  ownerUid,
  endpointId,
  hostname,
  disabled,
}: AdminBroadcastCardProps) {
  const { toast } = useToast();
  const [mediaType, setMediaType] = useState<AdminBroadcastMediaType>("text");
  const [title, setTitle] = useState("SENTINEL SECURITY ALERT");
  const [message, setMessage] = useState("");
  const [mediaUrl, setMediaUrl] = useState("");
  const [mediaBase64, setMediaBase64] = useState("");
  const [mediaMimeType, setMediaMimeType] = useState("");
  const [fileName, setFileName] = useState("");
  const [busy, setBusy] = useState<"send" | "dismiss" | null>(null);
  const [current, setCurrent] = useState<AdminBroadcastRecord | null>(null);

  useEffect(() => {
    if (!ownerUid || !endpointId) {
      setCurrent(null);
      return;
    }
    return subscribeAdminBroadcast(ownerUid, endpointId, setCurrent);
  }, [ownerUid, endpointId]);

  const handleFilePick = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    if (mediaType === "text" || file.type.startsWith("text/")) {
      const text = await file.text();
      setMessage(text.slice(0, 12000));
      setFileName(file.name);
      setMediaBase64("");
      setMediaMimeType("text/plain");
      toast({ title: "Text file loaded", description: `${file.name} ready to broadcast.` });
      return;
    }

    if (file.size > MAX_INLINE_BYTES) {
      toast({
        title: "File exceeds 650 KB inline limit",
        description: "For larger audio/video files, paste a direct HTTPS media URL below.",
        variant: "destructive",
      });
      return;
    }

    const b64 = await fileToBase64(file);
    setMediaBase64(b64);
    setMediaMimeType(file.type || "application/octet-stream");
    setFileName(file.name);
    setMediaUrl("");
    toast({
      title: "Media attached",
      description: `${file.name} (${Math.round(file.size / 1024)} KB) ready for instant fullscreen delivery.`,
    });
  };

  const handleSend = async () => {
    if (!ownerUid || !endpointId) return;
    if (mediaType === "text" && !message.trim()) {
      toast({ title: "Message required", description: "Enter alert text or load a .txt file.", variant: "destructive" });
      return;
    }
    if (mediaType !== "text" && !mediaBase64 && !mediaUrl.trim()) {
      toast({
        title: "Media required",
        description: `Upload a ${mediaType} file (<= 650 KB) or paste an HTTPS URL.`,
        variant: "destructive",
      });
      return;
    }

    setBusy("send");
    try {
      const id = await sendAdminBroadcast({
        ownerUid,
        endpointId,
        mediaType,
        title: title.trim() || "SENTINEL SYSTEM ALERT",
        message: message.trim(),
        mediaBase64: mediaBase64 || undefined,
        mediaMimeType: mediaMimeType || undefined,
        mediaUrl: mediaUrl.trim() || undefined,
        fileName: fileName || undefined,
      });
      toast({
        title: "System Broadcast Sent",
        description: `${mediaType.toUpperCase()} alert (${id.slice(0, 10)}) dispatched to ${hostname}.`,
      });
    } catch (err) {
      toast({
        title: "Broadcast failed",
        description: err instanceof Error ? err.message : "Could not send broadcast.",
        variant: "destructive",
      });
    } finally {
      setBusy(null);
    }
  };

  const handleDismiss = async () => {
    if (!ownerUid || !endpointId) return;
    setBusy("dismiss");
    try {
      await dismissAdminBroadcast(ownerUid, endpointId, current?.broadcastId);
      toast({
        title: "Remote Dismiss Sent",
        description: `Closing fullscreen alert / stopping media on ${hostname}.`,
      });
    } catch (err) {
      toast({
        title: "Dismiss failed",
        description: err instanceof Error ? err.message : "Error",
        variant: "destructive",
      });
    } finally {
      setBusy(null);
    }
  };

  const isActive = current?.status === "active";

  return (
    <div className="glass-card rounded-xl border border-primary/30 p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-bold uppercase tracking-wider flex items-center gap-2">
            <Megaphone className="w-4 h-4 text-primary" />
            Emergency System Broadcast &amp; Fullscreen Media
          </h2>
          <p className="text-xs text-muted-foreground mt-0.5">
            Send system notifications (text), forced fullscreen alerts (image/video), or instant audio to {hostname}, and close them remotely anytime.
          </p>
        </div>

        <div className="flex items-center gap-2">
          {current && (
            <span
              className={cn(
                "px-2.5 py-0.5 rounded-full text-[11px] font-bold border inline-flex items-center gap-1",
                isActive
                  ? "bg-rose-500/15 text-rose-400 border-rose-500/35"
                  : "bg-muted text-muted-foreground border-border"
              )}
            >
              {current.acknowledgedAt ? <CheckCircle2 className="w-3 h-3" /> : <Clock className="w-3 h-3" />}
              {isActive
                ? current.acknowledgedAt
                  ? `ACTIVE ON ${hostname}`
                  : "DISPATCHED"
                : "DISMISSED"}
            </span>
          )}
          <Button
            size="sm"
            variant="destructive"
            disabled={busy !== null || Boolean(disabled)}
            onClick={handleDismiss}
            className="gap-1.5"
          >
            <XCircle className="w-3.5 h-3.5" />
            {busy === "dismiss" ? "Closing..." : "Close / Dismiss on Device"}
          </Button>
        </div>
      </div>

      {/* Mode Selector */}
      <div className="flex flex-wrap gap-2">
        {(
          [
            { id: "text", label: "Text / System Alert", icon: MessageSquare },
            { id: "image", label: "Fullscreen Image", icon: ImageIcon },
            { id: "audio", label: "System Audio", icon: Volume2 },
            { id: "video", label: "Fullscreen Video", icon: Video },
          ] as const
        ).map((tab) => {
          const Icon = tab.icon;
          const active = mediaType === tab.id;
          return (
            <Button
              key={tab.id}
              type="button"
              size="sm"
              variant={active ? "default" : "outline"}
              onClick={() => {
                setMediaType(tab.id);
                setMediaBase64("");
                setFileName("");
              }}
              className="gap-1.5 text-xs"
            >
              <Icon className="w-3.5 h-3.5" />
              {tab.label}
            </Button>
          );
        })}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
        <div className="space-y-2">
          <Input
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Alert Title (e.g. EMERGENCY SECURITY NOTICE)"
            className="h-9 text-xs font-semibold"
          />
          <textarea
            value={message}
            onChange={(e) => setMessage(e.target.value)}
            rows={3}
            placeholder={
              mediaType === "text"
                ? "Enter system notification / emergency message text (or upload a .txt file)..."
                : "Optional caption displayed alongside fullscreen media..."
            }
            className="w-full rounded-md border border-input bg-background px-3 py-2 text-xs ring-offset-background placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          />
        </div>

        <div className="space-y-2">
          <label className="flex items-center justify-between gap-2 p-2.5 rounded-lg border border-dashed border-border hover:border-primary/50 cursor-pointer bg-muted/30">
            <span className="flex items-center gap-2 text-muted-foreground truncate">
              <Upload className="w-4 h-4 text-primary shrink-0" />
              {fileName
                ? `Attached: ${fileName}`
                : mediaType === "text"
                ? "Upload .txt file (optional)"
                : `Upload ${mediaType} file (<= 650 KB)`}
            </span>
            <input
              type="file"
              accept={
                mediaType === "text"
                  ? ".txt,text/plain"
                  : mediaType === "image"
                  ? "image/*"
                  : mediaType === "audio"
                  ? "audio/*"
                  : "video/*"
              }
              onChange={(e) => void handleFilePick(e)}
              className="hidden"
            />
          </label>

          {mediaType !== "text" && (
            <Input
              value={mediaUrl}
              onChange={(e) => {
                setMediaUrl(e.target.value);
                if (e.target.value.trim()) {
                  setMediaBase64("");
                  setFileName("");
                }
              }}
              placeholder={`Or paste direct HTTPS ${mediaType} URL (for larger files)`}
              className="h-9 text-xs font-mono"
            />
          )}

          <Button
            onClick={handleSend}
            disabled={busy !== null || Boolean(disabled)}
            className="w-full gap-1.5 font-bold"
          >
            <Send className="w-3.5 h-3.5" />
            {busy === "send"
              ? "Dispatching..."
              : mediaType === "text"
              ? "Send System Notification Now"
              : mediaType === "audio"
              ? "Play Audio on Endpoint Now"
              : `Display Fullscreen ${mediaType.toUpperCase()} Now`}
          </Button>
        </div>
      </div>
    </div>
  );
}
