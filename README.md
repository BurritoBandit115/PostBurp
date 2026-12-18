# 🧰 PostBurp (Postman 4 Burp)

A powerful Burp Suite extension that lets you **import**, **edit**, and **send API requests** directly from within Burp.  
Think of it as a lightweight Postman built into Burp — with full variable support and multi-cache isolation for different projects.

---

## 🚀 Features

- 📂 **Import API Definitions**
  - Supports **Postman Collections (JSON)** and **OpenAPI (YAML/JSON)**.
  - Automatically parses endpoints, parameters, and example bodies.

- 🧩 **Variable Support**
  - Use variables anywhere: `{{token}}`, `{{userId}}`, etc.
  - Edit variables easily in the **Variables** dialog.
  - Variables are substituted automatically before sending requests.

- 💾 **Cache Management**
  - Each project/client should have its own **cache file** (`.json`). This allows you to save any changes you've made like adding variables or changing requests.
  - Use **Select Cache** to choose or create a cache file.
  - **Save Cache** to persist requests and variables.
  - **Clear Cache** to remove all requests and variables from the current cache file.

- 🔄 **Request Management**
  - Add, remove, and edit requests directly in the GUI.
  - All edits are automatically saved when you click “Save Cache.”
  - Send requests through Burp or send them to **Repeater** for manual testing.

- 🎨 **Improved UI**
  - Works in both dark and light Burp themes.
  - Highlighted table editing in the variable editor.

---

## 🧱 Installation

1. Open **Burp Suite → Extender → Extensions**.
2. Click **Add**.
3. Set **Extension Type** to `Python`.
4. Select the file: ***burp_api_client.py***
5. Click **Next** — it should load successfully and show a new tab named **API Client**.

---

## 🖱️ Usage

### 1. Import an API
Click **Import API File**, and select:
- A Postman collection (`.json`)
- Or an OpenAPI spec (`.json` or `.yaml`)

All endpoints will appear in the **Requests** list.

---

### 2. Manage Caches
- Click **Select Cache...** to create or switch between different cache files.
- Each cache keeps its own requests and variables.
- Use **Save Cache** to save progress or **Clear Cache** to reset.

---

### 3. Edit & Send Requests
- Select a request from the left list.
- Modify method, URL, headers, or body in the editor on the right.
- Click **Send Request** to execute it directly.
- Or **Send to Repeater** to open it in Burp’s Repeater tab (with variables replaced).

---

### 4. Use Variables
- Click **Variables** to open the variable editor.
- Add or edit key/value pairs.
- Example:  `Token`:`Ghduh7126e787dwgqiujiowjai`
- Then in your request headers or body:
  - `Authorization: Bearer {{Token}}`
- Click **Save** in the variable editor to persist changes.

---

## 💡 Tips

- Always click **Save Cache** after editing requests or variables.
- To keep work separate for different clients, create one cache per client.
- The cache files are stored under:
  - `~/.api_client_caches/`
- If you switch caches, the list and variables will reload automatically.

---

## 🧩 Requirements

- Burp Suite (Community or Pro)
- Jython 2.7  
*(Configure under Burp → Extender → Options → Python Environment)*

---

## 🧠 Notes

- Works entirely offline (no external API calls).
- Supports both **HTTP** and **HTTPS** endpoints.
- Automatically prettifies JSON responses for readability.

---

## 🛠 Author

**Advanced API Client for Burp**  
Made by ~~ChadGPT~~ me
