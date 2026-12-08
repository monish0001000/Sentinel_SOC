import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { useAuth } from "@/context/AuthContext";
import { isFirebaseConfigured } from "@/lib/firebase";
import { EndpointRecord, subscribeEndpoints } from "@/lib/sentinelFirebaseRepo";

const SELECTED_ENDPOINT_STORAGE = "sentinel_selected_endpoint_id";

interface EndpointContextValue {
  endpoints: EndpointRecord[];
  selectedEndpointId: string;
  selectedEndpoint: EndpointRecord | null;
  selectEndpoint: (endpointId: string) => void;
}

const EndpointContext = createContext<EndpointContextValue>({
  endpoints: [],
  selectedEndpointId: "",
  selectedEndpoint: null,
  selectEndpoint: () => {},
});

export const EndpointProvider = ({ children }: { children: ReactNode }) => {
  const { user } = useAuth();
  const [endpoints, setEndpoints] = useState<EndpointRecord[]>([]);
  const [selectedEndpointId, setSelectedEndpointId] = useState<string>(
    () => sessionStorage.getItem(SELECTED_ENDPOINT_STORAGE) || ""
  );

  useEffect(() => {
    if (!isFirebaseConfigured || !user?.uid) {
      setEndpoints([]);
      return;
    }
    return subscribeEndpoints(user.uid, (list) => {
      const sorted = [...list].sort((a, b) => {
        if (a.computedStatus === "online" && b.computedStatus !== "online") return -1;
        if (b.computedStatus === "online" && a.computedStatus !== "online") return 1;
        return (a.hostname || "").localeCompare(b.hostname || "");
      });
      setEndpoints(sorted);
    });
  }, [user?.uid]);

  const effectiveId = useMemo(() => {
    if (endpoints.length === 0) return "";
    if (selectedEndpointId && endpoints.some((e) => e.endpointId === selectedEndpointId)) {
      return selectedEndpointId;
    }
    const firstOnline = endpoints.find((e) => e.computedStatus === "online");
    return (firstOnline || endpoints[0]).endpointId;
  }, [endpoints, selectedEndpointId]);

  const selectedEndpoint = useMemo(
    () => endpoints.find((e) => e.endpointId === effectiveId) || null,
    [endpoints, effectiveId]
  );

  const selectEndpoint = (endpointId: string) => {
    setSelectedEndpointId(endpointId);
    sessionStorage.setItem(SELECTED_ENDPOINT_STORAGE, endpointId);
  };

  return (
    <EndpointContext.Provider
      value={{
        endpoints,
        selectedEndpointId: effectiveId,
        selectedEndpoint,
        selectEndpoint,
      }}
    >
      {children}
    </EndpointContext.Provider>
  );
};

export const useSelectedEndpoint = () => useContext(EndpointContext);
