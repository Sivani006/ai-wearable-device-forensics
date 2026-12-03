const API_BASE = "/api";

export function getToken() {
  return localStorage.getItem("wf_token");
}

export function setToken(token) {
  if (token) {
    localStorage.setItem("wf_token", token);
  } else {
    localStorage.removeItem("wf_token");
  }
}

export async function apiRequest(path, options = {}) {
  const token = getToken();
  const headers = { ...(options.headers || {}) };
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }
  if (!(options.body instanceof FormData) && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }

  let response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      ...options,
      headers,
    });
  } catch {
    throw new Error(
      "Cannot reach Backend API (http://127.0.0.1:8000). Please start the backend server."
    );
  }

  if (response.status === 401) {
    setToken(null);
    localStorage.removeItem("wf_user");
  }

  const contentType = response.headers.get("content-type") || "";
  const isJson = contentType.includes("application/json");
  let data = null;
  if (isJson) {
    try {
      data = await response.json();
    } catch {
      data = null;
    }
  } else {
    data = await response.text();
  }

  if (!response.ok) {
    if (response.status >= 500 && (!data || typeof data === "string")) {
      throw new Error(
        `Backend API unavailable or returned HTTP ${response.status}. Make sure FastAPI is running on port 8000.`
      );
    }
    const errDetail =
      typeof data === "object" && data !== null ? data.detail || data : data;
    const message =
      typeof errDetail === "object"
        ? errDetail.reason || JSON.stringify(errDetail)
        : errDetail || `HTTP ${response.status}`;
    const err = new Error(message);
    err.status = response.status;
    err.payload = errDetail;
    throw err;
  }

  return data;
}

export async function downloadAuthenticatedFile(path, filename) {
  const token = getToken();
  const response = await fetch(`${API_BASE}${path}`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (!response.ok) {
    throw new Error(`Download failed (HTTP ${response.status})`);
  }
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
