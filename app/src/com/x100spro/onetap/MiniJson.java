package com.x100spro.onetap;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** 无依赖极简 JSON 解析器：object / array / string / number / bool / null。 */
class MiniJson {
    private final String s;
    private int p;

    private MiniJson(String s) { this.s = s; }

    static Object parse(String s) {
        MiniJson j = new MiniJson(s);
        j.ws();
        Object v = j.value();
        j.ws();
        return v;
    }

    private void ws() {
        while (p < s.length()) {
            char c = s.charAt(p);
            if (c == ' ' || c == '\n' || c == '\r' || c == '\t') p++;
            else break;
        }
    }

    private Object value() {
        if (p >= s.length()) return null;
        char c = s.charAt(p);
        switch (c) {
            case '{': return object();
            case '[': return array();
            case '"': return string();
            case 't': p += 4; return Boolean.TRUE;
            case 'f': p += 5; return Boolean.FALSE;
            case 'n': p += 4; return null;
            default: return number();
        }
    }

    private Map<String, Object> object() {
        LinkedHashMap<String, Object> m = new LinkedHashMap<String, Object>();
        p++; ws();
        if (p < s.length() && s.charAt(p) == '}') { p++; return m; }
        while (p < s.length()) {
            ws();
            String k = string();
            ws();
            if (p < s.length() && s.charAt(p) == ':') p++;
            ws();
            m.put(k, value());
            ws();
            if (p < s.length() && s.charAt(p) == ',') { p++; continue; }
            if (p < s.length() && s.charAt(p) == '}') { p++; break; }
            break;
        }
        return m;
    }

    private List<Object> array() {
        ArrayList<Object> a = new ArrayList<Object>();
        p++; ws();
        if (p < s.length() && s.charAt(p) == ']') { p++; return a; }
        while (p < s.length()) {
            ws();
            a.add(value());
            ws();
            if (p < s.length() && s.charAt(p) == ',') { p++; continue; }
            if (p < s.length() && s.charAt(p) == ']') { p++; break; }
            break;
        }
        return a;
    }

    private String string() {
        if (p >= s.length() || s.charAt(p) != '"') return "";
        p++;
        StringBuilder b = new StringBuilder();
        while (p < s.length()) {
            char c = s.charAt(p++);
            if (c == '"') break;
            if (c == '\\') {
                if (p >= s.length()) break;
                char e = s.charAt(p++);
                switch (e) {
                    case '"': b.append('"'); break;
                    case '\\': b.append('\\'); break;
                    case '/': b.append('/'); break;
                    case 'b': b.append('\b'); break;
                    case 'f': b.append('\f'); break;
                    case 'n': b.append('\n'); break;
                    case 'r': b.append('\r'); break;
                    case 't': b.append('\t'); break;
                    case 'u':
                        if (p + 4 <= s.length()) {
                            try { b.append((char) Integer.parseInt(s.substring(p, p + 4), 16)); }
                            catch (Exception ignored) { }
                            p += 4;
                        }
                        break;
                    default: b.append(e);
                }
            } else b.append(c);
        }
        return b.toString();
    }

    private Object number() {
        int st = p;
        while (p < s.length()) {
            char c = s.charAt(p);
            if (Character.isDigit(c) || c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E') p++;
            else break;
        }
        String t = s.substring(st, p);
        try {
            if (t.indexOf('.') < 0 && t.indexOf('e') < 0 && t.indexOf('E') < 0)
                return Long.valueOf(Long.parseLong(t));
            return Double.valueOf(Double.parseDouble(t));
        } catch (Exception e) { return 0L; }
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> map(Object o) {
        return o instanceof Map ? (Map<String, Object>) o : new LinkedHashMap<String, Object>();
    }

    @SuppressWarnings("unchecked")
    static List<Object> list(Object o) {
        return o instanceof List ? (List<Object>) o : new ArrayList<Object>();
    }

    static String str(Object o) {
        if (o == null) return "";
        if (o instanceof String) return (String) o;
        return String.valueOf(o);
    }
}
