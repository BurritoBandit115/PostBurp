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
    """Best-effort YAML -> dict conversion for OpenAPI documents."""
    # Fast path: use PyYAML when it is available on this JVM.
    try:
        import yaml
        data = yaml.safe_load(text)
        if isinstance(data, dict):
            return data
    except Exception:
        pass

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

                json_media = content.get("application/json") or content.get("application/json")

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
        """
        Build a compact API-client workspace:
        - action toolbar at the top
        - request collection/navigation on the left
        - request editor and response viewer on the right
        - headers and body in separate editor tabs
        """
        from javax.swing import JTabbedPane, ListSelectionModel
        from java.awt import GridLayout

        panel_bg = UIManager.getColor("Panel.background")
        dark_mode = (panel_bg is not None and
                     panel_bg.getRed() < 100 and
                     panel_bg.getGreen() < 100 and
                     panel_bg.getBlue() < 100)

        if dark_mode:
            bg = Color(43, 45, 48)
            surface = Color(52, 55, 59)
            field_bg = Color(35, 37, 40)
            fg = Color(230, 232, 235)
            muted = Color(165, 170, 178)
            border = Color(78, 82, 88)
            accent = Color(75, 125, 190)
            hover = Color(65, 72, 82)
        else:
            bg = Color(245, 247, 250)
            surface = Color(255, 255, 255)
            field_bg = Color(255, 255, 255)
            fg = Color(35, 39, 45)
            muted = Color(105, 112, 122)
            border = Color(215, 220, 227)
            accent = Color(45, 105, 175)
            hover = Color(225, 235, 247)

        mono = Font("Monospaced", Font.PLAIN, 13)
        ui_font = Font("Dialog", Font.PLAIN, 13)
        bold_font = Font("Dialog", Font.BOLD, 13)

        self._main_panel.setBackground(bg)
        self._main_panel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8))

        def titled_panel(title):
            p = JPanel(BorderLayout(6, 6))
            p.setBackground(surface)
            p.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(border),
                BorderFactory.createTitledBorder(
                    BorderFactory.createEmptyBorder(5, 7, 7, 7), title)))
            return p

        def style_text(component, font=None, editable=True):
            component.setFont(font or ui_font)
            component.setBackground(field_bg)
            component.setForeground(fg)
            component.setCaretColor(fg)
            if hasattr(component, "setEditable"):
                component.setEditable(editable)
            return component

        def make_btn(label, action, primary=False, width=None):
            button = JButton(label)
            button.setFont(bold_font if primary else ui_font)
            button.setFocusPainted(False)
            button.setBackground(accent if primary else surface)
            button.setForeground(Color.WHITE if primary else fg)
            button.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(accent if primary else border),
                BorderFactory.createEmptyBorder(6, 10, 6, 10)))
            if width:
                button.setPreferredSize(Dimension(width, 32))
            button.addActionListener(action)

            class ButtonHover(MouseAdapter):
                def mouseEntered(self, event):
                    if not primary:
                        button.setBackground(hover)
                def mouseExited(self, event):
                    button.setBackground(accent if primary else surface)

            button.addMouseListener(ButtonHover())
            return button

        # Top action bar: grouped controls rather than a row of oversized buttons.
        toolbar = JPanel(BorderLayout(8, 0))
        toolbar.setBackground(bg)

        file_actions = JPanel(FlowLayout(FlowLayout.LEFT, 5, 3))
        file_actions.setBackground(bg)
        file_actions.add(make_btn("Import API", ImportAction(self)))
        file_actions.add(make_btn("Save", SaveCacheAction(self)))
        file_actions.add(make_btn("Select Cache", SelectCacheAction(self)))
        file_actions.add(make_btn("Clear Cache", ClearCacheAction(self)))

        data_actions = JPanel(FlowLayout(FlowLayout.RIGHT, 5, 3))
        data_actions.setBackground(bg)
        data_actions.add(make_btn("Variables", ShowVarsAction(self)))
        data_actions.add(make_btn("+ Request", AddCallAction(self), True))
        data_actions.add(make_btn("Remove", RemoveCallAction(self)))

        toolbar.add(file_actions, BorderLayout.WEST)
        toolbar.add(data_actions, BorderLayout.EAST)
        self._main_panel.add(toolbar, BorderLayout.NORTH)

        # Request collection panel.
        left = titled_panel("Request Collection")
        self.endpoint_list = JList(self.list_model)
        self.endpoint_list.setSelectionMode(ListSelectionModel.SINGLE_SELECTION)
        self.endpoint_list.setFont(ui_font)
        self.endpoint_list.setBackground(field_bg)
        self.endpoint_list.setForeground(fg)
        self.endpoint_list.setSelectionBackground(accent)
        self.endpoint_list.setSelectionForeground(Color.WHITE)
        self.endpoint_list.setFixedCellHeight(30)
        self.endpoint_list.setBorder(BorderFactory.createEmptyBorder(3, 3, 3, 3))
        self.endpoint_list.addMouseListener(ListClick(self))
        left.add(JScrollPane(self.endpoint_list), BorderLayout.CENTER)

        collection_footer = JPanel(FlowLayout(FlowLayout.LEFT, 4, 2))
        collection_footer.setBackground(surface)
        self.request_count_label = JLabel("0 requests")
        self.request_count_label.setForeground(muted)
        self.request_count_label.setFont(Font("Dialog", Font.PLAIN, 11))
        collection_footer.add(self.request_count_label)
        left.add(collection_footer, BorderLayout.SOUTH)

        # Request editor.
        request_panel = titled_panel("Request")
        request_panel.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(border),
            BorderFactory.createTitledBorder("Request Editor")))

        editor = JPanel(GridBagLayout())
        editor.setBackground(surface)
        c = GridBagConstraints()
        c.insets = Insets(4, 5, 4, 5)
        c.fill = GridBagConstraints.HORIZONTAL
        c.weighty = 0.0

        def add_row(label, component, row, label_width=75):
            lbl = JLabel(label)
            lbl.setFont(bold_font)
            lbl.setForeground(muted)
            lc = GridBagConstraints()
            lc.gridx = 0
            lc.gridy = row
            lc.weightx = 0.0
            lc.fill = GridBagConstraints.HORIZONTAL
            lc.insets = Insets(4, 5, 4, 7)
            lc.ipadx = 0
            editor.add(lbl, lc)

            fc = GridBagConstraints()
            fc.gridx = 1
            fc.gridy = row
            fc.weightx = 1.0
            fc.fill = GridBagConstraints.HORIZONTAL
            fc.insets = Insets(4, 2, 4, 5)
            editor.add(component, fc)

        self.method_combo = JComboBox(
            ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"])
        self.method_combo.setFont(bold_font)
        self.method_combo.setBackground(field_bg)
        self.method_combo.setForeground(fg)

        self.host_field = style_text(JTextField())
        self.port_field = style_text(JTextField("80"))
        self.https_combo = JComboBox(["false", "true"])
        self.https_combo.setFont(ui_font)
        self.https_combo.setBackground(field_bg)
        self.https_combo.setForeground(fg)
        self.path_field = style_text(JTextField())

        add_row("Method", self.method_combo, 0)

        # Host, port and protocol share a compact row.
        destination = JPanel(GridBagLayout())
        destination.setBackground(surface)
        dc = GridBagConstraints()
        dc.insets = Insets(0, 0, 0, 5)
        dc.fill = GridBagConstraints.HORIZONTAL
        dc.weightx = 1.0
        dc.gridx = 0
        destination.add(self.host_field, dc)
        dc.gridx = 1
        dc.weightx = 0.0
        destination.add(JLabel("Port"), dc)
        dc.gridx = 2
        destination.add(self.port_field, dc)
        dc.gridx = 3
        destination.add(JLabel("HTTPS"), dc)
        dc.gridx = 4
        destination.add(self.https_combo, dc)
        add_row("Destination", destination, 1)
        add_row("Path", self.path_field, 2)

        # Keep the original component attributes so all request/cache logic
        # continues to operate exactly as before.
        self.headers_area = style_text(JTextArea(8, 60), mono)
        self.headers_area.setTabSize(4)
        self.body_area = style_text(JTextArea(12, 60), mono)
        self.body_area.setTabSize(4)
        self.headers_area.setLineWrap(False)
        self.body_area.setLineWrap(False)

        request_tabs = JTabbedPane()
        request_tabs.addTab("Headers", JScrollPane(self.headers_area))
        request_tabs.addTab("Body", JScrollPane(self.body_area))

        tc = GridBagConstraints()
        tc.gridx = 0
        tc.gridy = 3
        tc.gridwidth = 2
        tc.weightx = 1.0
        tc.weighty = 1.0
        tc.fill = GridBagConstraints.BOTH
        tc.insets = Insets(5, 5, 5, 5)
        editor.add(request_tabs, tc)

        request_buttons = JPanel(FlowLayout(FlowLayout.RIGHT, 7, 4))
        request_buttons.setBackground(surface)
        request_buttons.add(make_btn("Send to Repeater", SendToRepeaterAction(self)))
        request_buttons.add(make_btn("Send Request", SendAction(self), True))

        request_panel.add(editor, BorderLayout.CENTER)
        request_panel.add(request_buttons, BorderLayout.SOUTH)

        # Response viewer.
        response_panel = titled_panel("Response")
        self.response_area = style_text(JTextArea(), mono, False)
        self.response_area.setLineWrap(False)
        self.response_area.setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6))
        response_panel.add(JScrollPane(self.response_area), BorderLayout.CENTER)

        self.status_label = JLabel("Ready")
        self.status_label.setForeground(muted)
        self.status_label.setFont(Font("Dialog", Font.PLAIN, 11))
        response_footer = JPanel(FlowLayout(FlowLayout.LEFT, 4, 2))
        response_footer.setBackground(surface)
        response_footer.add(self.status_label)
        response_panel.add(response_footer, BorderLayout.SOUTH)

        # Vertical request/response split, inside the horizontal collection split.
        right_split = JSplitPane(JSplitPane.VERTICAL_SPLIT, request_panel, response_panel)
        right_split.setResizeWeight(0.58)
        right_split.setDividerLocation(0.58)
        right_split.setContinuousLayout(True)
        right_split.setBorder(BorderFactory.createEmptyBorder())

        main_split = JSplitPane(JSplitPane.HORIZONTAL_SPLIT, left, right_split)
        main_split.setDividerLocation(260)
        main_split.setResizeWeight(0.22)
        main_split.setContinuousLayout(True)
        main_split.setBorder(BorderFactory.createEmptyBorder())
        self._main_panel.add(main_split, BorderLayout.CENTER)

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

        return re.sub(r"\{\{([A-Za-z0-9_-]+)\}\}", repl, text)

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
