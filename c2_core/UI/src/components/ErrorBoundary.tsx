import React, { Component, type ErrorInfo, type ReactNode } from "react";
import { AlertTriangle, Home, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";

interface ErrorBoundaryProps {
  children: ReactNode;
  fallbackTitle?: string;
  resetKey?: string;
}

interface ErrorBoundaryState {
  hasError: boolean;
  error: Error | null;
  errorInfo: ErrorInfo | null;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  public state: ErrorBoundaryState = {
    hasError: false,
    error: null,
    errorInfo: null,
  };

  public static getDerivedStateFromError(error: Error): Partial<ErrorBoundaryState> {
    return { hasError: true, error };
  }

  public componentDidCatch(error: Error, errorInfo: ErrorInfo): void {
    this.setState({ error, errorInfo });
    console.error("[Sentinel ErrorBoundary] Uncaught render error:", error, errorInfo);
  }

  public componentDidUpdate(prevProps: ErrorBoundaryProps): void {
    if (this.state.hasError && prevProps.resetKey !== this.props.resetKey) {
      this.setState({ hasError: false, error: null, errorInfo: null });
    }
  }

  private handleReset = (): void => {
    this.setState({ hasError: false, error: null, errorInfo: null });
  };

  private handleReload = (): void => {
    window.location.reload();
  };

  private handleGoHome = (): void => {
    this.setState({ hasError: false, error: null, errorInfo: null });
    window.location.assign("/dashboard");
  };

  public render(): ReactNode {
    if (!this.state.hasError) {
      return this.props.children;
    }

    const message = this.state.error?.message || "An unexpected UI rendering error occurred.";
    const isChunkError =
      /dynamically imported module|ChunkLoadError|Loading chunk|Importing a module script failed/i.test(
        message
      );

    return (
      <div className="min-h-[60vh] w-full flex items-center justify-center p-6 bg-background text-foreground">
        <div className="max-w-lg w-full glass-card rounded-2xl border border-destructive/40 p-6 space-y-4 shadow-lg">
          <div className="flex items-start gap-3">
            <div className="p-2.5 rounded-xl bg-destructive/15 border border-destructive/30 shrink-0">
              <AlertTriangle className="w-6 h-6 text-destructive" />
            </div>
            <div className="min-w-0 space-y-1">
              <h2 className="text-lg font-bold tracking-tight">
                {this.props.fallbackTitle || "Sentinel SOC View Encountered an Error"}
              </h2>
              <p className="text-xs text-muted-foreground">
                {isChunkError
                  ? "A newer version of Sentinel SOC was deployed. Reload the page to fetch the latest UI modules."
                  : "A component error was caught safely so the console never goes blank."}
              </p>
            </div>
          </div>

          <div className="p-3 rounded-lg bg-muted/60 border border-border/60 text-xs font-mono text-destructive break-words">
            {message}
          </div>

          <div className="flex flex-wrap items-center gap-2 pt-1">
            <Button size="sm" onClick={this.handleReload} className="gap-1.5">
              <RefreshCw className="w-3.5 h-3.5" />
              Reload Page
            </Button>
            {!isChunkError && (
              <Button size="sm" variant="outline" onClick={this.handleReset}>
                Retry View
              </Button>
            )}
            <Button size="sm" variant="outline" onClick={this.handleGoHome} className="gap-1.5">
              <Home className="w-3.5 h-3.5" />
              Back to Overview
            </Button>
          </div>
        </div>
      </div>
    );
  }
}

export default ErrorBoundary;
