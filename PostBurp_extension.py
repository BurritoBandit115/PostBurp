# -*- coding: utf-8 -*-

# API Client for Burp (Jython 2.7)


from burp import IBurpExtender, ITab
from java.awt.event import ActionListener, MouseAdapter
from javax.swing import (JPanel, JButton, JScrollPane, JTextArea, JTextField, JLabel,
                         JComboBox, JOptionPane, DefaultListModel, JList, JSplitPane,
                         JFileChooser, JDialog, JTable)
from javax.swing.table import DefaultTableModel, DefaultTableCellRenderer
from javax.swing import BorderFactory, UIManager
from java.awt import Color, Font, Insets, FlowLayout, BorderLayout, GridBagLayout, GridBagConstraints, Dimension
import json, os, threading, re

# Multi-cache directory
CACHE_DIR = os.path.join(os.path.expanduser("~"), ".api_client_caches")
if not os.path.exists(CACHE_DIR):
    try:
        os.makedirs(CACHE_DIR)
    except:
        pass  # ignore permissions issues; later operations will show errors

# -------------------------
# Parsers & helpers 
# -------------------------
def yaml_to_json(text):
    lines = [l for l in text.splitlines() if l.strip() and not l.strip().startswith("#")]
    root = {}
    stack = [(0, root)]
    for line in lines:
        indent = len(line) - len(line.lstrip())
        left = line.lstrip()
        if ":" not in left:
            continue
        key, val = left.split(":",1)
        key = key.strip()
        val = val.strip()
        while stack and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]
        if val == "":
            newd = {}
            parent[key] = newd
            stack.append((indent, newd))
        else:
            if val.lower() in ("true","false"):
                v = (val.lower() == "true")
            else:
                try:
                    v = int(val)
                except:
                    try:
                        v = float(val)
                    except:
                        v = val
            parent[key] = v
    return root

def schema_to_example(schema):
    if not isinstance(schema, dict):
        return ""
    t = schema.get("type")
    if not t:
        if schema.get("properties"):
            t = "object"
        else:
            return ""
    if t == "object":
        o = {}
        props = schema.get("properties") or {}
        for k, v in props.items():
            o[k] = schema_to_example(v)
        return o
    if t == "array":
        items = schema.get("items") or {}
        return [schema_to_example(items)]
    if t == "string":
        return schema.get("example") or "string"
    if t in ("integer","number"):
        return schema.get("example") or 0
    if t == "boolean":
        return schema.get("example") or True
    return ""

def parse_postman_collection(parsed):
    out = []
    def walk(items):
        for it in items:
            if isinstance(it, dict) and 'request' in it:
                req = it['request']
                name = it.get('name', '')
                method = req.get('method', 'GET')
                headers = []
                for h in req.get('header', []):
                    k = h.get('key') or h.get('name') or ''
                    v = h.get('value') or ''
                    if k:
                        headers.append((k, v))
                host = "localhost"; port = 80; https = False; path = "/"
                url = req.get('url')
                if isinstance(url, dict):
                    host_parts = url.get('host') or []
                    if isinstance(host_parts, list):
                        host = ".".join(host_parts)
                    else:
                        host = host_parts
                    path_parts = url.get('path') or []
                    if isinstance(path_parts, list):
                        path = "/" + "/".join(path_parts)
                    else:
                        path = path_parts or "/"
                    proto = url.get('protocol') or ''
                    https = proto.lower() == 'https'
                    try:
                        port = int(url.get('port')) if url.get('port') else (443 if https else 80)
                    except:
                        port = 443 if https else 80
                elif isinstance(url, basestring):
                    try:
                        from java.net import URL
                        u = URL(url)
                        host = u.getHost()
                        port = u.getPort() if u.getPort() != -1 else (443 if u.getProtocol().lower()=='https' else 80)
                        https = (u.getProtocol().lower() == 'https')
                        path = u.getFile() or "/"
                    except:
                        path = url
                body = ""
                b = req.get('body')
                if isinstance(b, dict):
                    if b.get('mode') == 'raw':
                        body = b.get('raw', '')
                    elif 'raw' in b:
                        body = b.get('raw', '')
                out.append({
                    "name": name,
                    "method": method,
                    "host": host,
                    "port": port,
                    "https": https,
                    "path": path,
                    "headers": headers,
                    "body": body
                })
            if isinstance(it, dict) and 'item' in it:
                walk(it['item'])
    items = parsed.get('item') or []
    walk(items)
    return out

def parse_openapi(parsed):
    out = []
    host = "localhost"; port = 80; https = False
    servers = parsed.get("servers") or []
    if servers and isinstance(servers, list):
        url = servers[0].get("url", "http://localhost")
        try:
            from java.net import URL
            u = URL(url)
            host = u.getHost()
            proto = u.getProtocol()
            https = (proto == "https")
            port = u.getPort() if u.getPort() != -1 else (443 if https else 80)
        except:
            m = re.match(r'(https?)://([^/:]+)(?::(\d+))?', url)
            if m:
                proto = m.group(1)
                host = m.group(2)
                p = m.group(3)
                https = (proto == "https")
                port = int(p) if p else (443 if https else 80)
    paths = parsed.get("paths") or {}
    for pth, methods in paths.items():
        for method, info in methods.items():
            if method.lower() not in ["get","post","put","delete","patch","head","options"]:
                continue
            name = info.get("summary") or ("%s %s" % (method.upper(), pth))
            headers = []
            path_out = pth
            query_parts = []
            params = []
            if 'parameters' in methods and isinstance(methods['parameters'], list):
                params.extend(methods['parameters'])
            if 'parameters' in info and isinstance(info['parameters'], list):
                params.extend(info['parameters'])
            for param in params:
                pname = param.get("name")
                p_in = param.get("in")
                if not pname or not p_in:
                    continue
                if p_in == "path":
                    path_out = path_out.replace("{" + pname + "}", "{{%s}}" % pname)
                elif p_in == "query":
                    query_parts.append("%s={{%s}}" % (pname, pname))
                elif p_in == "header":
                    headers.append((pname, "{{%s}}" % pname))
            if query_parts:
                if "?" in path_out:
                    path_out = path_out + "&" + "&".join(query_parts)
                else:
                    path_out = path_out + "?" + "&".join(query_parts)
            body = ""
            reqBody = info.get("requestBody") or {}
            content = reqBody.get("content") if isinstance(reqBody, dict) else None
            if isinstance(content, dict):
                json_media = content.get("application/json") or content.get("application\/json")
                if isinstance(json_media, dict):
                    if "example" in json_media:
                        try:
                            body = json.dumps(json_media.get("example"))
                        except:
                            try:
                                body = json.dumps(json_media.get("example"), indent=2)
                            except:
                                body = str(json_media.get("example"))
                    elif "examples" in json_media:
                        exs = json_media.get("examples")
                        if isinstance(exs, dict) and len(exs) > 0:
                            for v in exs.values():
                                if isinstance(v, dict) and "value" in v:
                                    try:
                                        body = json.dumps(v.get("value"), indent=2)
                                    except:
                                        body = str(v.get("value"))
                                    break
                    elif "schema" in json_media:
                        try:
                            example_struct = schema_to_example(json_media.get("schema", {}))
                            body = json.dumps(example_struct, indent=2)
                        except:
                            body = ""
            out.append({
                "name": name,
                "method": method.upper(),
                "host": host,
                "port": port,
                "https": https,
                "path": path_out,
                "headers": headers or [("Content-Type","application/json")],
                "body": body
            })
    return out

# -------------------------
# VariableEditor 
# -------------------------
class VariableEditor(JDialog):
    def __init__(self, ext):
        super(VariableEditor, self).__init__(None, "Variables", True)
        self.ext = ext
        self.setSize(500, 300)
        self.setLayout(BorderLayout())

        panel_bg = UIManager.getColor("Panel.background")
        dark_mode = panel_bg and panel_bg.getRed() < 100 and panel_bg.getGreen() < 100 and panel_bg.getBlue() < 100
        bg_color = Color(43,43,43) if dark_mode else Color(255,255,255)
        fg_color = Color(230,230,230) if dark_mode else Color(0,0,0)
        edit_bg = Color(60,63,65) if dark_mode else Color(240,240,240)

        self.model = DefaultTableModel(["Variable", "Value"], 0)
        for k, v in ext.variables.items():
            self.model.addRow([k, v])

        self.table = JTable(self.model)
        self.table.setBackground(bg_color)
        self.table.setForeground(fg_color)
        self.table.setGridColor(Color.GRAY)
        self.table.setShowGrid(True)
        self.table.setFillsViewportHeight(True)

        class HighlightRenderer(DefaultTableCellRenderer):
            def getTableCellRendererComponent(self, table, value, isSelected, hasFocus, row, column):
                comp = super(HighlightRenderer, self).getTableCellRendererComponent(
                    table, value, isSelected, hasFocus, row, column)
                comp.setBackground(edit_bg if hasFocus or isSelected else bg_color)
                comp.setForeground(fg_color)
                return comp

        self.table.setDefaultRenderer(object, HighlightRenderer())
        self.add(JScrollPane(self.table), BorderLayout.CENTER)

        pnl = JPanel(FlowLayout())
        add_btn = JButton("Add", actionPerformed=lambda e: self.model.addRow(["", ""]))
        save_btn = JButton("Save", actionPerformed=lambda e: self.save())
        pnl.add(add_btn); pnl.add(save_btn)
        self.add(pnl, BorderLayout.SOUTH)

        self.setLocationRelativeTo(None)
        self.setVisible(True)

    def save(self):
        editor = self.table.getCellEditor()
        if editor: editor.stopCellEditing()
        self.ext.variables.clear()
        for i in range(self.model.getRowCount()):
            k = self.model.getValueAt(i, 0)
            v = self.model.getValueAt(i, 1)
            if k: self.ext.variables[str(k)] = str(v)
        self.ext.save_cache()
        JOptionPane.showMessageDialog(self, "Variables saved.")
        self.dispose()

# -------------------------
# ActionListener classes (must be defined before UI creation)
# -------------------------
class ImportAction(ActionListener):
    def __init__(self, ext): 
        self.ext = ext

    def actionPerformed(self, evt):
        chooser = JFileChooser()
        if chooser.showOpenDialog(None) != JFileChooser.APPROVE_OPTION:
            return
        f = chooser.getSelectedFile()
        try:
            content = open(str(f.getAbsolutePath()), "r").read()
        except Exception as e:
            JOptionPane.showMessageDialog(None, "Failed to read file: %s" % e)
            return

        parsed = None
        try:
            parsed = json.loads(content)
        except:
            try:
                parsed = yaml_to_json(content)
            except Exception as e:
                JOptionPane.showMessageDialog(None, "Failed to parse: %s" % e)
                return

        try:
            if "paths" in parsed:
                reqs = parse_openapi(parsed)
            elif "item" in parsed:
                reqs = parse_postman_collection(parsed)
            else:
                raise Exception("Unsupported format")

            # Ask user: Add to current cache or create new?
            options = ["Add to current cache", "Create new cache"]
            choice = JOptionPane.showOptionDialog(None,
                "How do you want to import the API?",
                "Import API",
                JOptionPane.DEFAULT_OPTION,
                JOptionPane.QUESTION_MESSAGE,
                None,
                options,
                options[0]
            )

            if choice == 1:  # Create new cache
                name = JOptionPane.showInputDialog(None, "Enter new cache name:")
                if not name:
                    JOptionPane.showMessageDialog(None, "Import cancelled: no cache name provided.")
                    return
                # ensure .json extension
                if not name.lower().endswith(".json"):
                    name = name + ".json"
                self.ext.CACHE_FILE = os.path.join(CACHE_DIR, name)
                # clear current data
                self.ext.requests[:] = []
                self.ext.variables.clear()
                self.ext.list_model.clear()
                # create new file
                try:
                    open(self.ext.CACHE_FILE, "w").write(json.dumps({"requests": [], "variables": {}}, indent=2))
                except:
                    JOptionPane.showMessageDialog(None, "Failed to create cache file.")
                    return

            # Add requests
            for r in reqs:
                self.ext.requests.append(r)
                self.ext.list_model.addElement(r.get("name", r.get("path", "")))

            self.ext.save_cache()
            JOptionPane.showMessageDialog(None, "Imported %d requests" % len(reqs))

        except Exception as e:
            JOptionPane.showMessageDialog(None, "Import error: %s" % e)


class SendAction(ActionListener):
    def __init__(self, ext): self.ext = ext
    def actionPerformed(self, evt):
        try:
            req_bytes, host, port, https = self.ext.build_request_bytes()
            svc = self.ext._helpers.buildHttpService(host, port, "https" if https else "http")
            t = threading.Thread(target=self._send, args=(svc, req_bytes)); t.setDaemon(True); t.start()
        except Exception as e:
            JOptionPane.showMessageDialog(None, "Send error: %s" % e)
    def _send(self, svc, req):
        try:
            resp = self.ext._callbacks.makeHttpRequest(svc, req)
            self.ext.response_area.setText(self.ext.pretty_json(resp.getResponse()))
        except Exception as e:
            self.ext.response_area.setText("Error sending: %s" % e)

class SendToRepeaterAction(ActionListener):
    def __init__(self, ext): self.ext = ext
    def actionPerformed(self, evt):
        try:
            req_bytes, host, port, https = self.ext.build_request_bytes()
            req_str = self.ext._helpers.bytesToString(req_bytes)
            resolved = self.ext.substitute_vars(req_str)
            req_final = self.ext._helpers.stringToBytes(resolved)
            # use "APIClient" tab title
            self.ext._callbacks.sendToRepeater(host, port, https, req_final, "APIClient")
            JOptionPane.showMessageDialog(None, "Request sent to Repeater with variables resolved.")
        except Exception as e:
            JOptionPane.showMessageDialog(None, "Repeater error: %s" % e)

class SaveCacheAction(ActionListener):
    def __init__(self, ext): self.ext = ext
    def actionPerformed(self, evt): self.ext.save_cache()

class SelectCacheAction(ActionListener):
    def __init__(self, ext): self.ext = ext
    def actionPerformed(self, evt):
        chooser = JFileChooser(CACHE_DIR)
        chooser.setFileSelectionMode(JFileChooser.FILES_ONLY)
        chooser.setDialogTitle("Select or create a cache file")
        if chooser.showSaveDialog(None) != JFileChooser.APPROVE_OPTION:
            return
        f = chooser.getSelectedFile()
        path = str(f.getAbsolutePath())
        # ensure extension
        if not path.lower().endswith(".json"):
            path = path + ".json"
        self.ext.CACHE_FILE = path
        self.ext.requests[:] = []
        self.ext.variables.clear()
        self.ext.list_model.clear()
        # create file if doesn't exist
        if not os.path.exists(self.ext.CACHE_FILE):
            try:
                open(self.ext.CACHE_FILE, "w").write(json.dumps({"requests": [], "variables": {}}, indent=2))
            except:
                pass
        self.ext.load_cache()
        JOptionPane.showMessageDialog(None, "Using cache: %s" % self.ext.CACHE_FILE)

class ClearCacheAction(ActionListener):
    def __init__(self, ext): self.ext = ext
    def actionPerformed(self, evt):
        confirm = JOptionPane.showConfirmDialog(None, "Are you sure you want to clear the current cache?", "Confirm", JOptionPane.YES_NO_OPTION)
        if confirm != JOptionPane.YES_OPTION:
            return
        # Clear in-memory structures
        self.ext.requests[:] = []
        self.ext.variables.clear()
        # Clear UI list
        # DefaultListModel has clear() in Swing
        try:
            self.ext.list_model.clear()
        except:
            # fallback: remove elements one by one
            try:
                while self.ext.list_model.getSize() > 0:
                    self.ext.list_model.remove(0)
            except:
                pass
        # Save empty cache to overwrite file
        self.ext.save_cache()
        JOptionPane.showMessageDialog(None, "Cache cleared (and saved).")

class ShowVarsAction(ActionListener):
    def __init__(self, ext): self.ext = ext
    def actionPerformed(self, evt): VariableEditor(self.ext)

class AddCallAction(ActionListener):
    def __init__(self, ext): self.ext = ext
    def actionPerformed(self, evt):
        name = JOptionPane.showInputDialog(None, "Enter request name:")
        if not name:
            return
        new_req = {"name": name, "method": "GET", "host": "localhost", "port": 80, "https": False, "path": "/", "headers": [], "body": ""}
        self.ext.requests.append(new_req)
        self.ext.list_model.addElement(name)
        self.ext.save_cache()
        JOptionPane.showMessageDialog(None, "Request '%s' added" % name)

class RemoveCallAction(ActionListener):
    def __init__(self, ext): self.ext = ext
    def actionPerformed(self, evt):
        idx = self.ext.endpoint_list.getSelectedIndex()
        if idx < 0:
            JOptionPane.showMessageDialog(None, "No request selected")
            return
        name = self.ext.list_model.getElementAt(idx)
        self.ext.list_model.remove(idx)
        for i, r in enumerate(list(self.ext.requests)):
            if r.get("name", r.get("path","")) == name:
                del self.ext.requests[i]
                break
        self.ext.save_cache()
        JOptionPane.showMessageDialog(None, "Request '%s' removed" % name)

class ListClick(MouseAdapter):
    def __init__(self, ext): self.ext = ext
    def mouseClicked(self, evt):
        idx = self.ext.endpoint_list.locationToIndex(evt.getPoint())
        if idx < 0: return
        name = self.ext.list_model.getElementAt(idx)
        for r in self.ext.requests:
            if r.get("name", r.get("path","")) == name:
                self.ext.populate_editor(r)
                break

# -------------------------
# Main BurpExtender (UI uses the action classes above)
# -------------------------
class BurpExtender(IBurpExtender, ITab):
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("PostBurp API Client")
        self.requests = []
        self.variables = {}
        self.list_model = DefaultListModel()
        self.CACHE_FILE = os.path.join(CACHE_DIR, "default.json")
        if not os.path.exists(self.CACHE_FILE):
            try:
                open(self.CACHE_FILE, "w").write(json.dumps({"requests": [], "variables": {}}, indent=2))
            except:
                pass

        self._main_panel = JPanel(BorderLayout())
        self._create_ui()
        callbacks.addSuiteTab(self)
        self.load_cache()
        print("[+] PostBurp extension loaded")

    def getTabCaption(self): return "PostBurp"
    def getUiComponent(self): return self._main_panel

    # UI builder 
    def _create_ui(self):
        bg_color = UIManager.getColor("Panel.background")
        dark_mode = bg_color and bg_color.getRed() < 100 and bg_color.getGreen() < 100 and bg_color.getBlue() < 100

        if dark_mode:
            btn_bg = Color(60, 63, 65); btn_fg = Color(220, 220, 220); border_color = Color(90, 90, 90)
            field_bg = Color(43, 43, 43); field_fg = Color(230, 230, 230)
            accent = Color(75, 110, 175)
        else:
            btn_bg = Color(240, 240, 240); btn_fg = Color(20, 20, 20); border_color = Color(200, 200, 200)
            field_bg = Color(255, 255, 255); field_fg = Color(0, 0, 0)
            accent = Color(70, 130, 180)

        mono = Font("Monospaced", Font.PLAIN, 12)
        consol = response_font = Font("Consolas", Font.PLAIN, 15)  # larger font

        top = JPanel(FlowLayout(FlowLayout.LEFT, 8, 5))
        top.setBorder(BorderFactory.createTitledBorder("Controls"))

        # HoverAdapter for buttons
        from java.awt.event import MouseAdapter
        class HoverAdapter(MouseAdapter):
            def __init__(self, btn, enter_color, exit_color):
                self.btn = btn
                self.enter_color = enter_color
                self.exit_color = exit_color
            def mouseEntered(self, e): self.btn.setBackground(self.enter_color)
            def mouseExited(self, e): self.btn.setBackground(self.exit_color)

        def make_btn(name, action):
            b = JButton(name)
            b.setPreferredSize(Dimension(140, 35))
            b.setFont(Font("Dialog", Font.BOLD, 13))
            b.setBackground(btn_bg)
            b.setForeground(btn_fg)
            b.setFocusPainted(False)
            b.setBorder(BorderFactory.createLineBorder(border_color))
            b.addActionListener(action)
            b.addMouseListener(HoverAdapter(b, accent, btn_bg))
            return b


        top.add(make_btn("Import API File", ImportAction(self)))
        top.add(make_btn("Save Cache", SaveCacheAction(self)))
        top.add(make_btn("Select Cache", SelectCacheAction(self)))
        top.add(make_btn("Clear Cache", ClearCacheAction(self)))
        top.add(make_btn("Variables", ShowVarsAction(self)))
        top.add(make_btn("Add Request", AddCallAction(self)))
        top.add(make_btn("Remove Request", RemoveCallAction(self)))
        self._main_panel.add(top, BorderLayout.NORTH)

        # Left list
        left = JPanel(BorderLayout())
        left.setBorder(BorderFactory.createTitledBorder("Requests"))
        self.endpoint_list = JList(self.list_model)
        self.endpoint_list.setBackground(field_bg); self.endpoint_list.setForeground(field_fg)
        self.endpoint_list.addMouseListener(ListClick(self))
        left.add(JScrollPane(self.endpoint_list), BorderLayout.CENTER)

        # Right editor
        right = JPanel(BorderLayout())
        editor_panel = JPanel(GridBagLayout()); editor_panel.setBorder(BorderFactory.createTitledBorder("Request Editor"))
        c = GridBagConstraints(); c.fill = GridBagConstraints.HORIZONTAL; c.insets = Insets(4,6,4,6)
        row = [0]
        def add_field(label, comp):
            c.gridx = 0; c.gridy = row[0]; c.weightx = 0.0
            lbl = JLabel(label); lbl.setForeground(btn_fg)
            editor_panel.add(lbl, c)
            c.gridx = 1; c.weightx = 1.0
            if isinstance(comp, JTextField) or isinstance(comp, JTextArea):
                comp.setBackground(field_bg); comp.setForeground(field_fg)
            editor_panel.add(comp, c)
            row[0] += 1

        self.method_combo = JComboBox(["GET","POST","PUT","DELETE","PATCH","HEAD","OPTIONS"]); add_field("Method:", self.method_combo)
        self.host_field = JTextField(); add_field("Host:", self.host_field)
        self.port_field = JTextField("80"); add_field("Port:", self.port_field)
        self.https_combo = JComboBox(["false","true"]); add_field("HTTPS:", self.https_combo)
        self.path_field = JTextField(); add_field("Path:", self.path_field)
        self.headers_area = JTextArea(6, 60); self.headers_area.setFont(consol); add_field("Headers:", JScrollPane(self.headers_area))
        self.body_area = JTextArea(10, 60); self.body_area.setFont(consol); add_field("Body:", JScrollPane(self.body_area))

        btn_panel = JPanel(FlowLayout(FlowLayout.RIGHT, 8, 5))
        send_btn = make_btn("Send Request", SendAction(self))
        repeater_btn = make_btn("Send to Repeater", SendToRepeaterAction(self))
        btn_panel.add(send_btn); btn_panel.add(repeater_btn)
        c.gridx = 0; c.gridy = row[0]; c.gridwidth = 2; editor_panel.add(btn_panel, c)
        right.add(editor_panel, BorderLayout.NORTH)

        response_panel = JPanel(BorderLayout()); response_panel.setBorder(BorderFactory.createTitledBorder("Response"))
        self.response_area = JTextArea(); self.response_area.setEditable(False)
        self.response_area.setFont(consol)
        self.response_area.setBackground(field_bg); self.response_area.setForeground(field_fg)
        response_panel.add(JScrollPane(self.response_area), BorderLayout.CENTER)
        right.add(response_panel, BorderLayout.CENTER)

        split = JSplitPane(JSplitPane.HORIZONTAL_SPLIT, left, right); split.setDividerLocation(320); split.setResizeWeight(0.25)
        self._main_panel.add(split, BorderLayout.CENTER)


    # populate editor from request dict
    def populate_editor(self, req):
        self.method_combo.setSelectedItem(req.get("method","GET"))
        self.host_field.setText(req.get("host",""))
        self.port_field.setText(str(req.get("port",80)))
        self.https_combo.setSelectedItem("true" if req.get("https") else "false")
        self.path_field.setText(req.get("path","/"))
        hdrs = "\n".join(["%s: %s" % (k, v) for (k, v) in req.get("headers", [])])
        self.headers_area.setText(hdrs)
        self.body_area.setText(req.get("body",""))

    # variable substitution ({{name}})
    def substitute_vars(self, text):
        if text is None: return ""
        def repl(match):
            name = match.group(1)
            return self.variables.get(name, match.group(0))
        return re.sub(r"\{\{([A-Za-z0-9_\-]+)\}\}", repl, text)

    # build raw request (with substituted vars)
    def build_request_bytes(self):
        method = self.method_combo.getSelectedItem()
        host = self.substitute_vars(self.host_field.getText().strip())
        path = self.substitute_vars(self.path_field.getText().strip() or "/")
        https = (self.https_combo.getSelectedItem() == "true")
        try: port = int(self.port_field.getText().strip())
        except: port = 443 if https else 80
        headers = []
        for line in self.headers_area.getText().splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                headers.append((self.substitute_vars(k.strip()), self.substitute_vars(v.strip())))
        if not any(h[0].lower()=="host" for h in headers):
            headers.insert(0, ("Host", host))
        body = self.substitute_vars(self.body_area.getText() or "")
        lines = ["%s %s HTTP/1.1" % (method, path)]
        for (k, v) in headers: lines.append("%s: %s" % (k, v))
        if body and not any(h[0].lower()=="content-length" for h in headers):
            lines.append("Content-Length: %d" % len(body))
        raw = "\r\n".join(lines) + "\r\n\r\n" + body
        return self._helpers.stringToBytes(raw), host, port, https

    # pretty-print JSON if possible
    def pretty_json(self, raw_bytes_or_text):
        try:
            txt = self._helpers.bytesToString(raw_bytes_or_text)
        except:
            txt = str(raw_bytes_or_text)
        try:
            parts = txt.split("\r\n\r\n", 1)
            if len(parts) == 2:
                body = parts[1]; parsed = json.loads(body); return parts[0] + "\r\n\r\n" + json.dumps(parsed, indent=2)
            else:
                parsed = json.loads(txt); return json.dumps(parsed, indent=2)
        except:
            return txt

    # cache save/load (uses self.CACHE_FILE)
    def save_cache(self):
        try:
            # --- Sync current editor contents back to selected request ---
            idx = self.endpoint_list.getSelectedIndex()
            if idx >= 0 and idx < len(self.requests):
                req = self.requests[idx]
                req["method"] = self.method_combo.getSelectedItem()
                req["host"] = self.host_field.getText().strip()
                req["port"] = int(self.port_field.getText().strip() or "80")
                req["https"] = (self.https_combo.getSelectedItem() == "true")
                req["path"] = self.path_field.getText().strip()
                # Parse headers
                hdrs = []
                for line in self.headers_area.getText().splitlines():
                    if ":" in line:
                        k, v = line.split(":", 1)
                        hdrs.append((k.strip(), v.strip()))
                req["headers"] = hdrs
                req["body"] = self.body_area.getText()

            # --- Save to cache file ---
            if not hasattr(self, "CACHE_FILE") or not self.CACHE_FILE:
                self.CACHE_FILE = os.path.join(CACHE_DIR, "default.json")

            data = {"requests": self.requests, "variables": self.variables}
            with open(self.CACHE_FILE, "w") as f:
                f.write(json.dumps(data, indent=2))

            print("[+] Cache saved to %s" % self.CACHE_FILE)

        except Exception as e:
            JOptionPane.showMessageDialog(None, "Error saving cache: %s" % e)



    def load_cache(self):
        try:
            if not hasattr(self, "CACHE_FILE") or not os.path.exists(self.CACHE_FILE):
                return
            data = json.load(open(self.CACHE_FILE))
            self.requests = data.get("requests", [])
            self.variables = data.get("variables", {})
            # populate list model
            try:
                self.list_model.clear()
            except:
                # fallback
                while self.list_model.getSize() > 0:
                    self.list_model.remove(0)
            for r in self.requests:
                self.list_model.addElement(r.get("name", r.get("path", "")))
        except Exception as e:
            print("[-] Failed to load cache:", e)

