import React, { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { AlertCircle, Bluetooth, FileSearch, KeyRound, Plug, Power, Radio, Usb } from "lucide-react";
import { apiRequest } from "../api/client";
import SeverityBadge from "../components/SeverityBadge";

const ICONS = {
  web_ble: Bluetooth,
  usb_adb: Usb,
  fitbit_api: KeyRound,
  companion_stream: Radio,
};

export default function LiveAnalysisPage() {
  const [adapters, setAdapters] = useState([]);
  const [sessions, setSessions] = useState([]);
  const [selectedAdapter, setSelectedAdapter] = useState("web_ble");
  const [authToken, setAuthToken] = useState("");
  const [consentChecked, setConsentChecked] = useState(false);
  const [activeSession, setActiveSession] = useState(null);
  const [liveEvents, setLiveEvents] = useState([]);
  const [limitationBanner, setLimitationBanner] = useState(null);
  const [busy, setBusy] = useState(false);
  const bleDeviceRef = useRef(null);

  const loadAdaptersAndSessions = async () => {
    try {
      const [adRes, sesRes] = await Promise.all([
        apiRequest("/live/adapters"),
        apiRequest("/live/sessions"),
      ]);
      setAdapters(adRes.adapters || []);
      setSessions(sesRes.sessions || []);
      const connected = (sesRes.sessions || []).find((s) => s.connection_status === "CONNECTED");
      if (connected) setActiveSession(connected);
    } catch (err) {
      setLimitationBanner(err.message);
    }
  };

  useEffect(() => {
    loadAdaptersAndSessions();
  }, []);

  useEffect(() => {
    if (!activeSession?.session_uid) return undefined;
    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${protocol}//${window.location.host}/api/live/ws/${activeSession.session_uid}`);
    ws.onmessage = (msg) => {
      try {
        const payload = JSON.parse(msg.data);
        if (payload.type === "LIVE_EVENTS" && Array.isArray(payload.events)) {
          setLiveEvents((prev) => {
            const seen = new Set(prev.map((e) => e.event_uid));
            const fresh = payload.events.filter((e) => !seen.has(e.event_uid));
            return [...fresh, ...prev];
          });
        }
      } catch {
        // ignore non-JSON frames
      }
    };
    return () => ws.close();
  }, [activeSession?.session_uid]);

  const handleConnect = async () => {
    setLimitationBanner(null);
    if (!consentChecked) {
      setLimitationBanner("Explicit user authorization consent must be checked before connecting to a real device.");
      return;
    }
    setBusy(true);
    try {
      if (selectedAdapter === "web_ble") {
        if (!navigator.bluetooth) {
          setLimitationBanner(
            "Web Bluetooth API (navigator.bluetooth) is not supported in this browser or context. Use Chrome/Edge over localhost/HTTPS, or switch to Offline Forensic File Analysis."
          );
          setBusy(false);
          return;
        }
        // Real browser BLE pairing dialog — requires actual physical BLE wearable
        const device = await navigator.bluetooth.requestDevice({
          acceptAllDevices: true,
          optionalServices: ["heart_rate", "battery_service", "device_information"],
        });
        bleDeviceRef.current = device;

        const connRes = await apiRequest("/live/connect", {
          method: "POST",
          body: JSON.stringify({
            adapter_id: "web_ble",
            authorization_granted: true,
            device_name: device.name || "Authorized BLE Wearable",
            device_identifier: device.id,
            credentials: { gatt_services: ["heart_rate", "battery_service"] },
          }),
        });
        setActiveSession(connRes);

        // Attach real GATT connection and subscribe to supported real characteristics
        try {
          const server = await device.gatt.connect();
          const initialEvents = [
            {
              device_id: device.id,
              device_type: "WebBLE-Wearable",
              event_type: "BLE_CONNECT",
              bluetooth_event: "GATT_CONNECTED",
              connection_status: "SUCCESS",
              data_volume_bytes: 128,
              raw_payload: { name: device.name, gatt_connected: server.connected },
            },
          ];

          try {
            const battSvc = await server.getPrimaryService("battery_service");
            const battChar = await battSvc.getCharacteristic("battery_level");
            const battVal = await battChar.readValue();
            initialEvents.push({
              device_id: device.id,
              device_type: "WebBLE-Wearable",
              event_type: "HEALTH_SYNC",
              bluetooth_event: "GATT_BATTERY_READ",
              connection_status: "SUCCESS",
              data_volume_bytes: battVal.byteLength,
              raw_payload: { battery_percent: battVal.getUint8(0) },
            });
          } catch {
            // Device does not expose standard Battery Service
          }

          const initIngest = await apiRequest("/live/ingest", {
            method: "POST",
            body: JSON.stringify({ session_uid: connRes.session_uid, events: initialEvents }),
          });
          if (initIngest.events?.length) {
            setLiveEvents((prev) => [...initIngest.events, ...prev]);
          }

          try {
            const hrSvc = await server.getPrimaryService("heart_rate");
            const hrChar = await hrSvc.getCharacteristic("heart_rate_measurement");
            await hrChar.startNotifications();
            hrChar.addEventListener("characteristicvaluechanged", async (evt) => {
              const dv = evt.target.value;
              const flags = dv.getUint8(0);
              const hrBpm = flags & 0x01 ? dv.getUint16(1, true) : dv.getUint8(1);
              try {
                await apiRequest("/live/ingest", {
                  method: "POST",
                  body: JSON.stringify({
                    session_uid: connRes.session_uid,
                    events: [
                      {
                        device_id: device.id,
                        device_type: "WebBLE-Wearable",
                        event_type: "HEART_RATE_SYNC",
                        bluetooth_event: "GATT_HEART_RATE_NOTIFY",
                        connection_status: "SUCCESS",
                        data_volume_bytes: dv.byteLength,
                        raw_payload: { heart_rate_bpm: hrBpm },
                      },
                    ],
                  }),
                });
              } catch {
                // ignore transient network failure during stream
              }
            });
          } catch {
            // Device does not expose standard Heart Rate GATT Service
          }
        } catch (gattErr) {
          setLimitationBanner(`BLE device paired (${device.name || device.id}), GATT stream note: ${gattErr.message}`);
        }
        await loadAdaptersAndSessions();
      } else {
        const connRes = await apiRequest("/live/connect", {
          method: "POST",
          body: JSON.stringify({
            adapter_id: selectedAdapter,
            authorization_granted: true,
            credentials: selectedAdapter === "fitbit_api" ? { access_token: authToken } : undefined,
          }),
        });
        setActiveSession(connRes);
        await loadAdaptersAndSessions();
      }
    } catch (err) {
      setLimitationBanner(
        err.message ||
          "Unable to connect to real wearable device. No fake telemetry will be generated."
      );
    } finally {
      setBusy(false);
    }
  };

  const handlePoll = async () => {
    if (!activeSession) return;
    setBusy(true);
    try {
      const res = await apiRequest(`/live/poll/${activeSession.session_uid}`, { method: "POST" });
      if (res.events?.length) {
        setLiveEvents((prev) => [...res.events, ...prev]);
      } else {
        setLimitationBanner(res.message || "No new real events returned by adapter.");
      }
      await loadAdaptersAndSessions();
    } catch (err) {
      setLimitationBanner(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleDisconnect = async () => {
    if (!activeSession) return;
    setBusy(true);
    try {
      if (bleDeviceRef.current?.gatt?.connected) {
        bleDeviceRef.current.gatt.disconnect();
      }
      await apiRequest(`/live/disconnect/${activeSession.session_uid}`, { method: "POST" });
      setActiveSession(null);
      await loadAdaptersAndSessions();
    } catch (err) {
      setLimitationBanner(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Option 2: Real Device Live Analysis</h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Authorized live wearable adapters (Web BLE, USB ADB, Official Web APIs, Companion Stream). Zero simulated telemetry.
        </p>
      </div>

      {/* Adapter Selector */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {adapters.map((ad) => {
          const Icon = ICONS[ad.adapter_id] || Plug;
          const isSelected = selectedAdapter === ad.adapter_id;
          return (
            <button
              key={ad.adapter_id}
              type="button"
              onClick={() => setSelectedAdapter(ad.adapter_id)}
              className={`text-left p-5 rounded-xl border transition-all ${
                isSelected
                  ? "bg-cyan-950/30 border-cyan-500/70"
                  : "bg-[#0B1120] border-slate-800 hover:border-slate-700"
              }`}
            >
              <div className="flex items-center justify-between mb-2">
                <div className="flex items-center gap-2 font-semibold text-sm text-slate-100">
                  <Icon className="w-4 h-4 text-cyan-400" />
                  {ad.name}
                </div>
                <span
                  className={`text-[10px] px-2 py-0.5 rounded-full font-mono border ${
                    ad.supported
                      ? "bg-emerald-950/60 text-emerald-300 border-emerald-700/60"
                      : "bg-amber-950/60 text-amber-300 border-amber-700/60"
                  }`}
                >
                  {ad.supported ? ad.transport : "HARDWARE_NOT_DETECTED"}
                </span>
              </div>
              <p className="text-xs text-slate-300 mb-2">{ad.description}</p>
              {ad.limitation_notice && (
                <p className="text-[11px] text-amber-300/90 bg-amber-950/30 border border-amber-800/40 rounded-lg p-2">
                  {ad.limitation_notice}
                </p>
              )}
            </button>
          );
        })}
      </div>

      {/* Authorization & Connect Controls */}
      <div className="bg-[#0B1120] border border-slate-800 rounded-xl p-5 space-y-4">
        {selectedAdapter === "fitbit_api" && (
          <div>
            <label className="block text-xs text-slate-300 mb-1">Fitbit OAuth2 Bearer Access Token</label>
            <input
              type="password"
              value={authToken}
              onChange={(e) => setAuthToken(e.target.value)}
              placeholder="Paste authorized Fitbit OAuth2 Bearer token"
              className="w-full px-3 py-2 rounded-lg bg-[#060913] border border-slate-700 text-xs text-slate-100 font-mono"
            />
          </div>
        )}

        <label className="flex items-start gap-2.5 text-xs text-slate-300 cursor-pointer">
          <input
            type="checkbox"
            checked={consentChecked}
            onChange={(e) => setConsentChecked(e.target.checked)}
            className="mt-0.5 rounded border-slate-600 bg-slate-900 text-cyan-500"
          />
          <span>
            I confirm explicit user authorization to acquire forensic telemetry from the selected wearable device or
            official API.
          </span>
        </label>

        <div className="flex flex-wrap items-center gap-3">
          {!activeSession ? (
            <button
              onClick={handleConnect}
              disabled={busy}
              className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-xs font-semibold text-white flex items-center gap-2"
            >
              <Plug className="w-4 h-4" />
              {busy ? "Requesting Authorization..." : "Authorize & Connect Real Device"}
            </button>
          ) : (
            <>
              <button
                onClick={handlePoll}
                disabled={busy}
                className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white"
              >
                Poll Authorized Device
              </button>
              <button
                onClick={handleDisconnect}
                disabled={busy}
                className="px-4 py-2 rounded-lg bg-red-600 hover:bg-red-500 text-xs font-semibold text-white flex items-center gap-1.5"
              >
                <Power className="w-3.5 h-3.5" />
                Disconnect Device
              </button>
            </>
          )}
          <Link
            to="/offline-analysis"
            className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 flex items-center gap-1.5"
          >
            <FileSearch className="w-3.5 h-3.5 text-cyan-400" />
            Switch to Offline File Import
          </Link>
        </div>

        {limitationBanner && (
          <div className="p-4 rounded-xl bg-amber-950/40 border border-amber-700/60 flex items-start gap-3 text-xs text-amber-200">
            <AlertCircle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <div className="space-y-1.5">
              <div className="font-semibold">Real Device Connection Notice</div>
              <div>{limitationBanner}</div>
              <div>
                <Link to="/offline-analysis" className="text-cyan-300 underline font-medium">
                  Import exported device logs (.csv, .log, .json, .txt) in Offline Forensic Analysis →
                </Link>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Active Session Status & Live Events */}
      {activeSession && (
        <div className="bg-[#0B1120] border border-emerald-800/60 rounded-xl p-5 space-y-3">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-emerald-300">
              Active Session: {activeSession.device_name} ({activeSession.session_uid})
            </span>
            <span className="font-mono text-slate-300">
              Status: {activeSession.connection_status} | {activeSession.data_collection_status}
            </span>
          </div>
          {activeSession.adapter_id === "companion_stream" && (
            <div className="p-3 rounded-lg bg-[#060913] border border-slate-800 text-[11px] font-mono text-cyan-300">
              Authorized companion client endpoint: POST /api/live/ingest with session_uid="{activeSession.session_uid}"
            </div>
          )}
          {liveEvents.length === 0 ? (
            <p className="text-xs text-slate-400">Waiting for genuine device telemetry events...</p>
          ) : (
            <div className="space-y-2">
              {liveEvents.map((ev) => (
                <div key={ev.event_uid} className="p-3 rounded-lg bg-slate-900/70 border border-slate-800 flex items-center justify-between text-xs">
                  <div>
                    <span className="font-mono text-cyan-300">{ev.event_uid}</span> — {ev.event_type} ({ev.device_id})
                    <div className="text-slate-400 mt-0.5">{ev.reason_for_detection}</div>
                  </div>
                  <SeverityBadge severity={ev.severity} />
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Session History */}
      <div className="bg-[#0B1120] border border-slate-800 rounded-xl p-5">
        <h2 className="text-sm font-semibold mb-3">Live Connection Session History</h2>
        {sessions.length === 0 ? (
          <p className="text-xs text-slate-400">No live device sessions recorded yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-4">Session ID</th>
                  <th className="py-2 pr-4">Adapter</th>
                  <th className="py-2 pr-4">Device</th>
                  <th className="py-2 pr-4">Status</th>
                  <th className="py-2 pr-4">Events</th>
                  <th className="py-2">Suspicious</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {sessions.map((s) => (
                  <tr key={s.session_uid}>
                    <td className="py-2 pr-4 font-mono text-cyan-300">{s.session_uid}</td>
                    <td className="py-2 pr-4 font-mono">{s.adapter_id}</td>
                    <td className="py-2 pr-4">{s.device_name}</td>
                    <td className="py-2 pr-4 font-mono">{s.connection_status}</td>
                    <td className="py-2 pr-4 font-mono">{s.events_received}</td>
                    <td className="py-2 font-mono text-amber-400">{s.suspicious_detected}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
