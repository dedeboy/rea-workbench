"""REA Workbench IDA Pro export script.

Run headless via:
  REA_IDA_REQUEST=request.json REA_IDA_RESPONSE=response.json \
    idat -A -Sproviders/ida/rea_ida_export.py <target-copy>

Request JSON:  {"command": "overview|function|decompile|instructions|xrefs|search", "query": "..."}
Response JSON: {"ok": true, "command": ..., "data": {...}} or {"ok": false, "error": {"code": ..., "message": ...}}
"""
import json
import os
import traceback


def _write(obj):
    path = os.environ.get("REA_IDA_RESPONSE")
    if not path:
        return
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh)


def _hex(ea):
    return "0x%x" % (ea & 0xffffffffffffffff)


def _clean(text):
    try:
        import ida_lines
        return ida_lines.tag_remove(text or "")
    except Exception:
        return text or ""


def _resolve_function(query):
    import ida_funcs
    import ida_name
    import idautils

    q = (query or "").strip()
    if not q:
        raise ReaError("invalid_request", "Missing function name or 0x address")
    if q.lower().startswith("0x"):
        try:
            ea = int(q, 16)
            f = ida_funcs.get_func(ea)
            if f is not None:
                return f
        except Exception:
            pass
    lower = q.lower()
    partial = None
    exact = None
    for ea in idautils.Functions():
        name = ida_funcs.get_func_name(ea) or ida_name.get_ea_name(ea) or ""
        lname = name.lower()
        if lname == lower or lname == "_" + lower or lname.endswith("::" + lower) or lname.endswith("." + lower):
            exact = ida_funcs.get_func(ea)
            break
        if partial is None and lower in lname:
            partial = ida_funcs.get_func(ea)
    if exact is not None:
        return exact
    if partial is not None:
        return partial
    raise ReaError("not_found", "Function not found: %s" % q)


class ReaError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _fn_name(f):
    import ida_funcs
    import ida_name
    try:
        return ida_funcs.get_func_name(f.start_ea) or ida_name.get_ea_name(f.start_ea) or _hex(f.start_ea)
    except Exception:
        return _hex(f.start_ea)


def _function_info(f, include_calls=True):
    import ida_funcs
    info = {
        "name": _fn_name(f),
        "address": _hex(f.start_ea),
        "size": int(f.end_ea - f.start_ea) if f.end_ea and f.end_ea >= f.start_ea else 0,
        "external": bool(getattr(f, "flags", 0) & getattr(ida_funcs, "FUNC_THUNK", 0)) if False else False,
    }
    try:
        import ida_segment
        seg = ida_segment.getseg(f.start_ea)
        info["segment"] = ida_segment.get_segm_name(seg) if seg else None
    except Exception:
        pass
    if include_calls:
        info["calls"] = _calls_of(f)
    return info


def _calls_of(f):
    import idc
    import idautils
    import ida_name
    import ida_funcs
    calls = []
    seen = set()
    try:
        for ea in idautils.FuncItems(f.start_ea):
            mnem = (idc.print_insn_mnem(ea) or "").lower()
            if mnem.startswith("call") or mnem in ("bl", "blx", "blr"):
                target = idc.get_operand_value(ea, 0)
                if target and target != 0xffffffffffffffff:
                    tf = ida_funcs.get_func(target)
                    name = _fn_name(tf) if tf is not None else (ida_name.get_ea_name(target) or _hex(target))
                    if name not in seen:
                        seen.add(name)
                        calls.append(name)
    except Exception:
        pass
    return calls


def _callers_of(f):
    import idautils
    import ida_funcs
    out = []
    seen = set()
    try:
        for xref in idautils.XrefsTo(f.start_ea, 0):
            cf = ida_funcs.get_func(xref.frm)
            if cf is not None and cf.start_ea != f.start_ea:
                name = _fn_name(cf)
                if name not in seen:
                    seen.add(name)
                    out.append(name)
    except Exception:
        pass
    try:
        for xref in idautils.XrefsTo(f.start_ea, 0):
            if xref.type in (getattr(getattr(__import__("ida_xref"), "fl_CN", None), "id", -1), getattr(getattr(__import__("ida_xref"), "fl_CF", None), "id", -2)):
                pass
    except Exception:
        pass
    return out


def _instructions_of(f):
    import idc
    import idautils
    rows = []
    try:
        for ea in idautils.FuncItems(f.start_ea):
            line = _clean(idc.generate_disasm_line(ea, 0)).strip()
            parts = line.split(None, 1)
            mnemonic = parts[0] if parts else ""
            operands = parts[1] if len(parts) > 1 else ""
            try:
                raw = idc.get_bytes(ea, idc.get_item_size(ea))
                raw_hex = raw.hex() if raw else ""
            except Exception:
                raw_hex = ""
            row = {"address": _hex(ea), "bytes": raw_hex, "mnemonic": mnemonic, "operands": operands}
            try:
                cmt = _clean(idc.get_cmt(ea, False) or "").strip()
                if cmt:
                    row["comment"] = cmt
            except Exception:
                pass
            rows.append(row)
    except Exception:
        pass
    return rows


def _string_value(ea):
    import ida_bytes
    import ida_nalt
    try:
        raw = ida_bytes.get_strlit_contents(ea, -1, ida_nalt.STRTYPE_C)
        if raw:
            return raw.decode("utf-8", "replace")
    except Exception:
        pass
    return None


def _string_references(f):
    import idautils
    rows = []
    seen = set()
    for ea in idautils.FuncItems(f.start_ea):
        try:
            for ref in idautils.DataRefsFrom(ea):
                s = _string_value(ref)
                if s:
                    key = (_hex(ref), s)
                    if key not in seen:
                        seen.add(key)
                        rows.append({"address": _hex(ref), "value": s, "from": _hex(ea)})
        except Exception:
            continue
    return rows


def _decompile(f):
    import ida_hexrays
    if not ida_hexrays.init_hexrays_plugin():
        raise ReaError("decompiler_unavailable", "Hex-Rays decompiler is not available in this IDA installation or license")
    cfunc = ida_hexrays.decompile(f.start_ea)
    if cfunc is None:
        raise ReaError("provider_failed", "Hex-Rays decompile returned no result")
    return str(cfunc)


def cmd_overview():
    import ida_loader
    import ida_nalt
    import idautils
    import ida_funcs
    funcs = []
    total = 0
    for ea in idautils.Functions():
        total += 1
        if len(funcs) < 5000:
            f = ida_funcs.get_func(ea)
            if f is not None:
                funcs.append(_function_info(f, include_calls=False))
    imports = []
    try:
        for i in range(ida_nalt.get_import_module_qty()):
            mod = ida_nalt.get_import_module_name(i) or ""
            def cb(ea, name, ordinal):
                imports.append({"name": name or (str(ordinal) if ordinal is not None else _hex(ea)), "module": mod})
                return True
            ida_nalt.enum_import_names(i, cb)
            if len(imports) > 3000:
                break
    except Exception:
        pass
    return {
        "program": ida_nalt.get_root_filename() or "",
        "input_path": ida_nalt.get_input_file_path() or "",
        "image_base": _hex(ida_nalt.get_imagebase()),
        "entry_point": _hex(ida_nalt.get_entry(getattr(ida_nalt, "ENTRY_MAIN", 0))) if hasattr(ida_nalt, "get_entry") else None,
        "function_count": total,
        "functions_truncated": total > 5000,
        "functions": funcs,
        "imports": imports,
        "processor": ida_idaapi_get_processor() if False else None,
    }


def cmd_function(query):
    import ida_hexrays
    f = _resolve_function(query)
    data = _function_info(f, include_calls=True)
    data["callers"] = _callers_of(f)
    data["string_references"] = _string_references(f)
    try:
        if ida_hexrays.init_hexrays_plugin():
            data["pseudocode"] = _decompile(f)
        else:
            data["pseudocode"] = None
            data["pseudocode_note"] = "Hex-Rays decompiler unavailable"
    except Exception as e:
        data["pseudocode"] = None
        data["pseudocode_note"] = str(e)
    data["instructions"] = _instructions_of(f)
    data["instruction_count"] = len(data["instructions"])
    return data


def cmd_decompile(query):
    f = _resolve_function(query)
    data = _function_info(f, include_calls=True)
    data["callers"] = _callers_of(f)
    data["string_references"] = _string_references(f)
    data["pseudocode"] = _decompile(f)
    return data


def cmd_instructions(query):
    f = _resolve_function(query)
    data = _function_info(f, include_calls=False)
    data["instructions"] = _instructions_of(f)
    data["instruction_count"] = len(data["instructions"])
    return data


def _refs_to(ea):
    import idautils
    import ida_funcs
    rows = []
    seen = set()
    for xref in idautils.XrefsTo(ea, 0):
        cf = ida_funcs.get_func(xref.frm)
        row = {
            "from": _hex(xref.frm), "to": _hex(xref.to),
            "type": _xref_type_name(xref.type),
            "is_call": bool(getattr(xref, "iscode", False) and xref.type == 17),
        }
        if cf is not None:
            row["function"] = _fn_name(cf)
        key = json.dumps(row, sort_keys=True)
        if key not in seen:
            seen.add(key)
            rows.append(row)
    return rows


def _xref_type_name(t):
    try:
        import ida_xref
        for name in dir(ida_xref):
            if name.startswith("fl_") and isinstance(getattr(ida_xref, name), int) and getattr(ida_xref, name) == t:
                return name
    except Exception:
        pass
    return str(t)


def cmd_xrefs(query):
    q = (query or "").strip()
    data = {"query": q}
    f = None
    try:
        f = _resolve_function(q)
    except ReaError:
        f = None
    if f is not None:
        data["function"] = _function_info(f, include_calls=True)
        data["callers"] = _callers_of(f)
        data["references_to_entry"] = _refs_to(f.start_ea)
        data["string_references"] = _string_references(f)
        return data
    if q.lower().startswith("0x"):
        ea = int(q, 16)
        data["references_to"] = _refs_to(ea)
        return data
    import idautils
    import ida_bytes
    strings = []
    try:
        for s in idautils.Strings():
            text = str(s)
            if q.lower() in text.lower():
                strings.append({"address": _hex(s.ea), "value": text, "references": _refs_to(s.ea)})
                if len(strings) >= 60:
                    break
    except Exception:
        pass
    data["matching_strings"] = strings
    if not strings:
        raise ReaError("not_found", "No function, address or string matched: %s" % q)
    return data


def cmd_search(query):
    import idautils
    import ida_name
    q = (query or "").strip()
    if not q:
        raise ReaError("invalid_request", "Missing search query")
    lower = q.lower()
    functions = []
    for ea in idautils.Functions():
        name = ida_name.get_ea_name(ea) or ""
        if lower in name.lower():
            functions.append({"name": name, "address": _hex(ea)})
            if len(functions) >= 200:
                break
    strings = []
    try:
        for s in idautils.Strings():
            text = str(s)
            if lower in text.lower():
                strings.append({"address": _hex(s.ea), "value": text})
                if len(strings) >= 100:
                    break
    except Exception:
        pass
    imports = []
    try:
        import ida_nalt
        for i in range(ida_nalt.get_import_module_qty()):
            mod = ida_nalt.get_import_module_name(i) or ""
            def cb(ea, name, ordinal):
                if lower in (name or "").lower():
                    imports.append({"name": name, "module": mod})
                return True
            ida_nalt.enum_import_names(i, cb)
    except Exception:
        pass
    return {"query": q, "functions": functions, "strings": strings, "imports": imports}


def ida_idaapi_get_processor():
    return None


def main():
    try:
        import ida_auto
        try:
            ida_auto.auto_wait()
        except Exception:
            pass
        req_path = os.environ.get("REA_IDA_REQUEST")
        if not req_path:
            _write({"ok": False, "error": {"code": "invalid_request", "message": "REA_IDA_REQUEST is not set"}})
            return
        with open(req_path, "r", encoding="utf-8") as fh:
            request = json.load(fh)
        command = request.get("command", "overview")
        query = request.get("query", "")
        handlers = {
            "overview": lambda: cmd_overview(),
            "function": lambda: cmd_function(query),
            "decompile": lambda: cmd_decompile(query),
            "instructions": lambda: cmd_instructions(query),
            "xrefs": lambda: cmd_xrefs(query),
            "search": lambda: cmd_search(query),
        }
        if command not in handlers:
            raise ReaError("invalid_request", "Unknown IDA command: %s" % command)
        data = handlers[command]()
        _write({"ok": True, "command": command, "data": data})
    except ReaError as e:
        _write({"ok": False, "error": {"code": e.code, "message": str(e)}})
    except Exception as e:
        _write({"ok": False, "error": {"code": "provider_failed", "message": "%s: %s" % (type(e).__name__, e), "trace": traceback.format_exc()[-2000:]}})
    finally:
        try:
            import ida_pro
            ida_pro.qexit(0)
        except Exception:
            pass


if __name__ == "__main__":
    main()
