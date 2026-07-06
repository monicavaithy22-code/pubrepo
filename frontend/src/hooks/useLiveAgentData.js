import { useEffect, useState } from 'react';
import axios from 'axios';

const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000';

export function useLiveAgentData(intervalMs = 1000) {
  const [liveSystems, setLiveSystems] = useState([]);
  const [liveFindings, setLiveFindings] = useState([]);

  useEffect(() => {
    let active = true;

    const load = async () => {
      try {
        const [agentsResponse, findingsResponse] = await Promise.all([
          axios.get(`${API_URL}/api/agents`),
          axios.get(`${API_URL}/api/findings`),
        ]);

        if (!active) {
          return;
        }

        setLiveSystems(Array.isArray(agentsResponse.data) ? agentsResponse.data : []);
        setLiveFindings(Array.isArray(findingsResponse.data) ? findingsResponse.data : []);
      } catch {
        if (!active) {
          return;
        }

        setLiveSystems([]);
        setLiveFindings([]);
      }
    };

    load();
    const timer = window.setInterval(load, intervalMs);

    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [intervalMs]);

  return { liveSystems, liveFindings };
}

export async function fetchAgentDetails(agentKey) {
  const response = await axios.get(`${API_URL}/api/agents/${encodeURIComponent(agentKey)}`);
  return response.data;
}
