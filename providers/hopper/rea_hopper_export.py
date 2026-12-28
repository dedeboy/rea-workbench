"""REA Workbench Hopper export script.

Launched inside Hopper's Python runtime (hopper --python rea_hopper_export.py <target>):
  REA_HOPPER_REQUEST=request.json REA_HOPPER_RESPONSE=response.json

Reads request JSON {"command":"overview|function|decompile|instructions|xrefs|search","query":"..."}
and writes a JSON response. Uses only Hopper's public Python API.
"""
import json
import os
import time
import traceback


def _write(obj):
    path = os.environ.get("REA_HOPPER_RESPONSE")
    if not path:
        return
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh)


def _hex(address):
    try:
        return "0x%x" % (int(address) & 0xffffffffffffffff)
    except Exception:
        return str(address)


class ReaError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _get_document():
    holder = globals().get("Document")
    if holder is None:
        raise ReaError("provider_unavailable", "Hopper Document API is not available (run inside Hopper)")
    doc = None
    try:
        doc = holder.getCurrentDocument()
    except Exception:
        doc = None
    if doc is None:
        try:
            docs = holder.getAllDocuments()
            doc = docs[0] if docs else None
        except Exception:
            doc = None
    if doc is None:
        raise ReaError("provider_failed", "Hopper has no open document")
    try:
        if getattr(doc, "backgroundProcessActive", False):
            try:
                doc.waitForBackgroundProcessToEnd()
            except Exception:
                for _ in range(120):
                    if not getattr(doc, "backgroundProcessActive", False):
                        break
                    time.sleep(0.5)
    except Exception:
        pass
    return doc


def _iter_procedures(document):
    seen = set()
    for segment in document.getSegmentsList():
        try:
            count = segment.getProcedureCount()
        except Exception:
            count = 0
        for index in range(count):
            try:
                proc = segment.getProcedureAtIndex(index)
                entry = proc.getEntryPoint()
                if entry in seen:
                    continue
                seen.add(entry)
                yield proc
            except Exception:
                continue


def _proc_name(proc):
    try:
        return proc.getSegment().getNameAtAddress(proc.getEntryPoint()) or _hex(proc.getEntryPoint())
    except Exception:
        return _hex(proc.getEntryPoint())


def _resolve_procedure(document, query):
    q = (query or "").strip()
    if not q:
        raise ReaError("invalid_request", "Missing function name or 0x address")
    if q.lower().startswith("0x"):
        try:
            addr = int(q, 16)
            for seg in document.getSegmentsList():
                try:
                    proc = seg.getProcedureAtAddress(addr)
                    if proc is not None:
                        return proc
                except Exception:
                    continue
        except Exception:
            pass
    lower = q.lower()
    partial = None
    for proc in _iter_procedures(document):
        name = _proc_name(proc).lower()
        if name == lower or name.endswith("." + lower) or name.endswith("::" + lower):
            return proc
        if partial is None and lower in name:
            partial = proc
    if partial is not None:
        return partial
    raise ReaError("not_found", "Function not found: " + q)


def _render_ins(address, ins):
    try:
        parts = []
        for i in range(ins.getArgumentCount()):
            arg = ins.getFormattedArgument(i)
            if arg:
                parts.append(arg)
        text = ins.getInstructionString()
        if parts:
            text += " " + ", ".join(parts)
        return text
    except Exception:
        return ""


def _block_end(proc, block):
    end = block.getEndingAddress()
    try:
        owner_at = getattr(proc, "getBasicBlockAtAddress", None)
        if callable(owner_at) and owner_at(end) == block:
            ins = proc.getSegment().getInstructionAtAddress(end)
            if ins is not None and ins.getInstructionLength() > 0:
                return end + ins.getInstructionLength()
    except Exception:
        pass
    return end


def _instructions_of(proc):
    rows = []
    seen = set()
    segment = proc.getSegment()
    for block in proc.basicBlockIterator():
        addr = block.getStartingAddress()
        end = _block_end(proc, block)
        guard = 0
        while addr < end and guard < 200000:
            guard += 1
            if addr in seen:
                addr += 1
                continue
            ins = segment.getInstructionAtAddress(addr)
            if ins is None:
                break
            length = 0
            try:
                length = ins.getInstructionLength()
            except Exception:
                length = 0
            if length <= 0 or addr + length > end:
                break
            seen.add(addr)
            text = _render_ins(addr, ins)
            parts = text.split(None, 1)
            rows.append({
                "address": _hex(addr),
                "bytes": "",
                "mnemonic": parts[0] if parts else "",
                "operands": parts[1] if len(parts) > 1 else "",
                "text": text,
            })
            addr += length
    return rows


def _procedure_info(proc, include_calls=True):
    info = {"name": _proc_name(proc), "address": _hex(proc.getEntryPoint())}
    try:
        info["argument_count"] = proc.getArgumentCount()
    except Exception:
        pass
    try:
        callers = []
        for caller in proc.getAllCallerProcedures():
            callers.append(_proc_name(caller))
        info["callers"] = sorted(set(callers))
    except Exception:
        info["callers"] = []
    if include_calls:
        try:
            callees = []
            for callee in proc.getAllCalleeProcedures():
                callees.append(_proc_name(callee))
            info["calls"] = sorted(set(callees))
        except Exception:
            info["calls"] = []
    return info


def cmd_overview(document):
    funcs = []
    total = 0
    for proc in _iter_procedures(document):
        total += 1
        if len(funcs) < 5000:
            funcs.append(_procedure_info(proc, include_calls=False))
    segments = []
    for seg in document.getSegmentsList():
        try:
            segments.append({"name": seg.getName(), "start": _hex(seg.getStartingAddress()), "length": seg.getLength()})
        except Exception:
            pass
    return {
        "program": document.getDocumentName() if hasattr(document, "getDocumentName") else "",
        "executable_path": document.getExecutableFilePath() if hasattr(document, "getExecutableFilePath") else "",
        "entry_point": _hex(document.getEntryPoint()) if hasattr(document, "getEntryPoint") else None,
        "function_count": total,
        "functions": funcs,
        "segments": segments,
        "decompiler": "Hopper procedure.decompile()",
    }


def cmd_function(document, query):
    proc = _resolve_procedure(document, query)
    data = _procedure_info(proc, include_calls=True)
    try:
        data["pseudocode"] = proc.decompile()
    except Exception as e:
        data["pseudocode"] = None
        data["pseudocode_note"] = str(e)
    data["instructions"] = _instructions_of(proc)
    data["instruction_count"] = len(data["instructions"])
    return data


def cmd_decompile(document, query):
    proc = _resolve_procedure(document, query)
    data = _procedure_info(proc, include_calls=True)
    try:
        data["pseudocode"] = proc.decompile()
    except Exception as e:
        raise ReaError("provider_failed", "Hopper decompile failed: %s" % e)
    return data


def cmd_instructions(document, query):
    proc = _resolve_procedure(document, query)
    data = _procedure_info(proc, include_calls=False)
    data["instructions"] = _instructions_of(proc)
    data["instruction_count"] = len(data["instructions"])
    return data


def cmd_xrefs(document, query):
    q = (query or "").strip()
    data = {"query": q}
    try:
        proc = _resolve_procedure(document, q)
    except ReaError:
        proc = None
    if proc is not None:
        data["function"] = _procedure_info(proc, include_calls=True)
        data["callers"] = _procedure_info(proc, include_calls=False).get("callers", [])
        return data
    if q.lower().startswith("0x"):
        data["references"] = []
        for seg in document.getSegmentsList():
            try:
                data["references"].extend(seg.getReferencesOfAddress(int(q, 16)))
            except Exception:
                pass
        return data
    raise ReaError("not_found", "No procedure matched: " + q)


def cmd_search(document, query):
    q = (query or "").strip()
    if not q:
        raise ReaError("invalid_request", "Missing search query")
    lower = q.lower()
    funcs = []
    for proc in _iter_procedures(document):
        info = _procedure_info(proc, include_calls=False)
        if lower in info["name"].lower():
            funcs.append(info)
            if len(funcs) >= 200:
                break
    strings = []
    for seg in document.getSegmentsList():
        try:
            for entry in seg.getStringsList():
                try:
                    addr = entry[0] if isinstance(entry, (tuple, list)) else entry
                    text = seg.getNameAtAddress(addr) or ""
                    if lower in text.lower():
                        strings.append({"address": _hex(addr), "value": text})
                except Exception:
                    continue
        except Exception:
            continue
        if len(strings) >= 100:
            break
    return {"query": q, "functions": funcs, "strings": strings[:100]}


def main():
    try:
        request_path = os.environ.get("REA_HOPPER_REQUEST")
        if not request_path:
            _write({"ok": False, "error": {"code": "invalid_request", "message": "REA_HOPPER_REQUEST is not set"}})
            return
        with open(request_path, "r", encoding="utf-8") as fh:
            request = json.load(fh)
        command = request.get("command", "overview")
        query = request.get("query", "")
        document = _get_document()
        handlers = {
            "overview": lambda: cmd_overview(document),
            "function": lambda: cmd_function(document, query),
            "decompile": lambda: cmd_decompile(document, query),
            "instructions": lambda: cmd_instructions(document, query),
            "xrefs": lambda: cmd_xrefs(document, query),
            "search": lambda: cmd_search(document, query),
        }
        if command not in handlers:
            raise ReaError("invalid_request", "Unknown Hopper command: " + command)
        data = handlers[command]()
        _write({"ok": True, "command": command, "data": data})
    except ReaError as e:
        _write({"ok": False, "error": {"code": e.code, "message": str(e)}})
    except Exception as e:
        _write({"ok": False, "error": {"code": "provider_failed", "message": "%s: %s" % (type(e).__name__, e), "trace": traceback.format_exc()[-2000:]}})
    finally:
        try:
            document = globals().get("Document").getCurrentDocument() if globals().get("Document") else None
        except Exception:
            document = None


if __name__ == "__main__":
    main()
