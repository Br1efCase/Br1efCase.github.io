import hashlib
import io
import ipaddress
import math
import re
import struct
import zipfile
import zlib
from urllib.parse import urlsplit


MAX_ARCHIVE_BYTES = 20 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 5000
MAX_CLASS_COUNT = 1000
MAX_CLASS_BYTES = 4 * 1024 * 1024
MAX_SOURCE_ARCHIVE_BYTES = 50 * 1024 * 1024
MAX_RESOURCE_TEXT_BYTES = 256 * 1024
MAX_RESOURCE_TEXT_TOTAL = 4 * 1024 * 1024

NETWORK_APIS = (
    ("java/net/Socket", "TCP socket APIs"),
    ("java/net/DatagramSocket", "UDP socket APIs"),
    ("java/net/ServerSocket", "listening socket APIs"),
    ("java/net/URL.openConnection", "URL connection APIs"),
    ("java/net/HttpURLConnection", "HTTP connection APIs"),
    ("java/net/http/HttpClient", "Java HTTP client APIs"),
    ("java/net/URLConnection", "URL connection APIs"),
    ("java/net/InetAddress", "DNS and address lookup APIs"),
    ("java/nio/channels/SocketChannel", "NIO socket APIs"),
    ("okhttp", "OkHttp networking APIs"),
    ("org/apache/http", "Apache HTTP networking APIs"),
    ("java/websocket", "WebSocket APIs"),
)

BEHAVIOR_RULES = (
    (
        "process_execution",
        "Process execution",
        ("java/lang/Runtime.exec", "java/lang/ProcessBuilder"),
        "Can start operating-system processes; the reference alone does not prove it is called.",
    ),
    (
        "file_writes",
        "File writes",
        (
            "java/io/FileOutputStream",
            "java/nio/file/Files.write",
            "java/nio/file/Files.copy",
            "java/nio/file/Files.move",
        ),
        "References APIs that can write or move files.",
    ),
    (
        "class_loading",
        "Dynamic class loading",
        ("java/lang/ClassLoader.defineClass", "java/net/URLClassLoader"),
        "Can load classes dynamically, including classes obtained or generated at runtime.",
    ),
    (
        "reflection",
        "Reflection",
        ("java/lang/reflect", "java/lang/Class.forName", "java/lang/invoke/MethodHandles"),
        "Uses reflective or method-handle APIs, which can hide call paths.",
    ),
    (
        "decoding",
        "Encoded-data decoding",
        (
            "java/util/Base64",
            "javax/crypto/Cipher",
            "javax/crypto/spec/SecretKeySpec",
            "java/util/zip/Inflater",
        ),
        "References decoding, decompression, or cryptography APIs often used by packed or encrypted data.",
    ),
    (
        "persistence",
        "Persistence-related APIs",
        (
            "java/util/Preferences",
            "java/io/FileWriter",
            "java/nio/file/Files.write",
            "java/lang/Runtime.addShutdownHook",
        ),
        "References APIs that could be used to store state or maintain process behavior.",
    ),
    (
        "input_capture",
        "Input or screen capture APIs",
        (
            "java/awt/Robot",
            "java/awt/Toolkit.getSystemClipboard",
            "java/awt/event/KeyListener",
            "java/awt/event/KeyEvent",
        ),
        "References keyboard, screen, or clipboard APIs; context is required to determine use.",
    ),
)

NETWORK_PATTERN = re.compile(r"(?i)\b(?:https?|wss?|ftp)://[^\s\"'<>]+")
IP_PATTERN = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?![\w.])")
IPV6_PATTERN = re.compile(
    r"(?<![\w:])(?:\[[0-9a-f:.]{2,45}\]|(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4})(?![\w:])",
    re.IGNORECASE,
)
DOMAIN_PATTERN = re.compile(
    r"(?i)(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z]{2,63}(?::\d{1,5})?(?![\w.-])"
)

PAYLOAD_EXTENSIONS = {
    ".apk": "Android package",
    ".bat": "Windows batch script",
    ".cmd": "Windows command script",
    ".com": "DOS/Windows executable",
    ".dll": "Windows library",
    ".dylib": "macOS library",
    ".exe": "Windows executable",
    ".jar": "nested Java archive",
    ".js": "JavaScript file",
    ".msi": "Windows installer",
    ".ps1": "PowerShell script",
    ".sh": "shell script",
    ".so": "native library",
    ".vbs": "VBScript file",
    ".zip": "nested archive",
}
TEXT_RESOURCE_EXTENSIONS = {
    ".cfg", ".conf", ".html", ".ini", ".js", ".json", ".properties",
    ".ps1", ".sh", ".txt", ".xml", ".yaml", ".yml",
}


class AnalysisError(ValueError):
    pass


def _read_u2(data, offset):
    if offset + 2 > len(data):
        raise AnalysisError("The JAR contains a truncated Java class file.")
    return struct.unpack_from(">H", data, offset)[0], offset + 2


def _read_u4(data, offset):
    if offset + 4 > len(data):
        raise AnalysisError("The JAR contains a truncated Java class file.")
    return struct.unpack_from(">I", data, offset)[0], offset + 4


def _skip_attributes(data, offset, count):
    for _ in range(count):
        _, offset = _read_u2(data, offset)
        length, offset = _read_u4(data, offset)
        offset += length
        if offset > len(data):
            raise AnalysisError("The JAR contains a malformed Java class attribute.")
    return offset


def parse_class(data):
    if len(data) < 10 or data[:4] != b"\xca\xfe\xba\xbe":
        raise AnalysisError("A class entry is not a valid Java class file.")
    minor, major = struct.unpack_from(">HH", data, 4)
    count, offset = _read_u2(data, 8)
    utf8 = {}
    class_name_indexes = []
    string_indexes = []
    references = []
    name_and_types = {}
    classes = {}
    index = 1

    while index < count:
        if offset >= len(data):
            raise AnalysisError("The JAR contains a truncated Java constant pool.")
        tag = data[offset]
        offset += 1
        if tag == 1:
            length, offset = _read_u2(data, offset)
            end = offset + length
            if end > len(data):
                raise AnalysisError("The JAR contains a truncated Java string.")
            utf8[index] = data[offset:end].decode("utf-8", "replace")
            offset = end
        elif tag in (3, 4):
            offset += 4
        elif tag in (5, 6):
            offset += 8
            index += 1
        elif tag == 7:
            name_index, offset = _read_u2(data, offset)
            class_name_indexes.append((index, name_index))
        elif tag == 8:
            string_index, offset = _read_u2(data, offset)
            string_indexes.append(string_index)
        elif tag in (9, 10, 11):
            class_index, offset = _read_u2(data, offset)
            name_and_type_index, offset = _read_u2(data, offset)
            references.append((class_index, name_and_type_index))
        elif tag == 12:
            name_index, offset = _read_u2(data, offset)
            descriptor_index, offset = _read_u2(data, offset)
            name_and_types[index] = (name_index, descriptor_index)
        elif tag in (16, 19, 20):
            _, offset = _read_u2(data, offset)
        elif tag in (17, 18):
            _, offset = _read_u2(data, offset)
            _, offset = _read_u2(data, offset)
        elif tag == 15:
            offset += 1
            _, offset = _read_u2(data, offset)
        else:
            raise AnalysisError("The JAR contains an unsupported Java class constant.")
        if offset > len(data):
            raise AnalysisError("The JAR contains a truncated Java constant pool.")
        index += 1

    for class_index, name_index in class_name_indexes:
        classes[class_index] = utf8.get(name_index, "")

    _, offset = _read_u2(data, offset)  # access flags
    this_class_index, offset = _read_u2(data, offset)
    _, offset = _read_u2(data, offset)  # super class
    interface_count, offset = _read_u2(data, offset)
    offset += interface_count * 2
    field_count, offset = _read_u2(data, offset)
    for _ in range(field_count):
        _, offset = _read_u2(data, offset)
        _, offset = _read_u2(data, offset)
        _, offset = _read_u2(data, offset)
        attribute_count, offset = _read_u2(data, offset)
        offset = _skip_attributes(data, offset, attribute_count)
    method_count, offset = _read_u2(data, offset)
    declared_methods = []
    for _ in range(method_count):
        _, offset = _read_u2(data, offset)
        name_index, offset = _read_u2(data, offset)
        _, offset = _read_u2(data, offset)
        declared_methods.append(utf8.get(name_index, ""))
        attribute_count, offset = _read_u2(data, offset)
        offset = _skip_attributes(data, offset, attribute_count)

    member_references = []
    for class_index, name_and_type_index in references:
        owner = classes.get(class_index, "")
        pair = name_and_types.get(name_and_type_index)
        if pair:
            member_name = utf8.get(pair[0], "")
            member_references.append("{0}.{1}".format(owner, member_name))

    return {
        "major_version": major,
        "minor_version": minor,
        "class_name": classes.get(this_class_index, ""),
        "classes": [classes.get(class_index, "") for class_index, _ in class_name_indexes],
        "strings": [utf8.get(string_index, "") for string_index in string_indexes],
        "member_references": member_references,
        "declared_methods": declared_methods,
    }


def _archive(data):
    if len(data) > MAX_ARCHIVE_BYTES:
        raise AnalysisError("The JAR exceeds the 20 MiB upload limit.")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        infos = archive.infolist()
    except (zipfile.BadZipFile, OSError, ValueError):
        raise AnalysisError("The selected file is not a readable JAR/ZIP archive.")
    if len(infos) > MAX_ARCHIVE_ENTRIES:
        archive.close()
        raise AnalysisError("The JAR contains too many archive entries to analyze safely.")
    total_size = sum(info.file_size for info in infos)
    if total_size > MAX_UNCOMPRESSED_BYTES:
        archive.close()
        raise AnalysisError("The JAR expands beyond the 128 MiB analysis limit.")
    return archive, infos


def _origin(value):
    try:
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in ("http", "https", "ws", "wss", "ftp") or not parsed.hostname:
            return None
        host = parsed.hostname.lower()
        try:
            if ipaddress.ip_address(host).version == 6:
                host = "[" + host + "]"
        except ValueError:
            pass
        if parsed.port:
            host += ":" + str(parsed.port)
        return parsed.scheme.lower() + "://" + host
    except ValueError:
        return None


def _network_indicators(strings):
    indicators = {}

    def add_ip(candidate):
        try:
            address = ipaddress.ip_address(candidate)
            indicators[(str(address), "ip")] = {
                "value": str(address),
                "type": "IP address",
            }
        except ValueError:
            return

    for value in strings:
        for match in NETWORK_PATTERN.findall(value):
            origin = _origin(match.rstrip(".,);]"))
            if origin:
                indicators[(origin, "url")] = {
                    "value": origin,
                    "type": "URL origin",
                }
        for match in IP_PATTERN.findall(value):
            candidate = match.split(":", 1)[0]
            add_ip(candidate)
        for match in IPV6_PATTERN.findall(value):
            candidate = match[1:-1] if match.startswith("[") else match
            add_ip(candidate)
        for match in DOMAIN_PATTERN.findall(value):
            candidate = match.rstrip(".")
            if "://" in value:
                continue
            host = candidate.rsplit(":", 1)[0] if ":" in candidate else candidate
            try:
                ipaddress.ip_address(host)
                continue
            except ValueError:
                pass
            indicators[(host.lower(), "domain")] = {
                "value": host.lower(),
                "type": "domain",
            }
    return sorted(indicators.values(), key=lambda item: (item["type"], item["value"]))[:200]


def _entropy(value):
    if not value:
        return 0.0
    counts = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = float(len(value))
    return -sum((count / length) * math.log(count / length, 2) for count in counts.values())


def _obfuscation_analysis(class_names, methods, strings, class_count):
    short_classes = [
        name.split("/")[-1]
        for name in class_names
        if name and len(name.split("/")[-1]) <= 2 and "$" not in name
    ]
    short_methods = [name for name in methods if name and len(name) <= 2 and name not in ("<init>", "<clinit>")]
    high_entropy_strings = [
        value for value in strings if len(value) >= 48 and _entropy(value) >= 4.6
    ]
    indicators = []
    if class_count >= 5 and len(short_classes) / float(class_count) >= 0.35:
        indicators.append("Many classes have one- or two-character names.")
    if len(short_methods) >= 12:
        indicators.append("Many declared methods have one- or two-character names.")
    if len(high_entropy_strings) >= 3:
        indicators.append("Several long string constants have high entropy.")
    return {
        "detected": bool(indicators),
        "confidence": "heuristic",
        "indicators": indicators,
        "note": (
            "These patterns can indicate obfuscation but also occur in ordinary software. "
            "Decompilation does not reliably reverse encrypted strings or restore original names."
        ),
    }


def analyze_jar(data, file_name):
    archive, infos = _archive(data)
    try:
        class_infos = [
            info for info in infos
            if not info.is_dir() and info.filename.lower().endswith(".class")
        ]
        if len(class_infos) > MAX_CLASS_COUNT:
            raise AnalysisError("The JAR has more than 1,000 class files; analysis is capped.")
        parsed_count = 0
        java_versions = set()
        parse_failures = []
        all_strings = []
        all_member_references = []
        all_class_names = []
        declared_class_names = []
        all_declared_methods = []
        for info in class_infos:
            if info.file_size > MAX_CLASS_BYTES:
                parse_failures.append(info.filename)
                continue
            try:
                parsed = parse_class(archive.read(info))
            except (
                AnalysisError,
                RuntimeError,
                zipfile.BadZipFile,
                NotImplementedError,
                zlib.error,
                EOFError,
            ):
                parse_failures.append(info.filename)
                continue
            parsed_count += 1
            java_versions.add(parsed["major_version"])
            all_strings.extend(parsed["strings"])
            all_member_references.extend(parsed["member_references"])
            all_class_names.extend(parsed["classes"])
            declared_class_names.append(parsed["class_name"])
            all_declared_methods.extend(parsed["declared_methods"])

        payloads = []
        nested_archives = []
        for info in infos:
            if info.is_dir():
                continue
            name = info.filename
            suffix = name.lower().rsplit(".", 1)
            extension = "." + suffix[-1] if len(suffix) == 2 else ""
            if extension in PAYLOAD_EXTENSIONS and not name.lower().endswith(".class"):
                item = {
                    "path": name[:240],
                    "type": PAYLOAD_EXTENSIONS[extension],
                    "size": info.file_size,
                }
                payloads.append(item)
                if extension in (".jar", ".zip", ".apk"):
                    nested_archives.append(name)

        manifest = {}
        resource_text_bytes = 0
        text_resources_scanned = 0
        resource_scan_incomplete = False
        manifest_info = next(
            (info for info in infos if info.filename.upper() == "META-INF/MANIFEST.MF"),
            None,
        )
        if manifest_info and manifest_info.file_size <= 1024 * 1024:
            try:
                manifest_text = archive.read(manifest_info).decode("utf-8", "replace")
            except (
                RuntimeError,
                zipfile.BadZipFile,
                NotImplementedError,
                zlib.error,
                EOFError,
            ):
                manifest_text = ""
                parse_failures.append(manifest_info.filename)
            unfolded = re.sub(r"\r?\n ", "", manifest_text)
            for line in unfolded.splitlines():
                if ":" in line:
                    key, value = line.split(":", 1)
                    if key.lower() in (
                        "main-class",
                        "premain-class",
                        "agent-class",
                        "class-path",
                        "multi-release",
                    ):
                        manifest[key] = value.strip()
            all_strings.append(manifest_text)

        for info in infos:
            if info.is_dir() or info.filename.upper() == "META-INF/MANIFEST.MF":
                continue
            suffix = info.filename.lower().rsplit(".", 1)
            extension = "." + suffix[-1] if len(suffix) == 2 else ""
            if extension not in TEXT_RESOURCE_EXTENSIONS:
                continue
            if (
                info.file_size > MAX_RESOURCE_TEXT_BYTES
                or resource_text_bytes + info.file_size > MAX_RESOURCE_TEXT_TOTAL
            ):
                resource_scan_incomplete = True
                continue
            try:
                text = archive.read(info).decode("utf-8", "replace")
            except (
                RuntimeError,
                zipfile.BadZipFile,
                NotImplementedError,
                zlib.error,
                EOFError,
            ):
                resource_scan_incomplete = True
                continue
            resource_text_bytes += info.file_size
            text_resources_scanned += 1
            all_strings.append(text)

        references = sorted(set(all_member_references))
        referenced_text = "\n".join(references + [item for item in all_class_names])
        network_apis = []
        for pattern, label in NETWORK_APIS:
            if pattern.lower() not in referenced_text.lower():
                continue
            evidence = [
                reference for reference in references
                if pattern.lower() in reference.lower()
            ]
            if not evidence:
                evidence = [
                    name for name in all_class_names
                    if pattern.lower() in name.lower()
                ]
            network_apis.append({
                "api": label,
                "evidence": evidence[:20] or [pattern],
            })

        behaviors = []
        for behavior_id, title, patterns, description in BEHAVIOR_RULES:
            evidence = [reference for reference in references if any(
                pattern.lower() in reference.lower() for pattern in patterns
            )]
            if not evidence:
                evidence = [name for name in all_class_names if any(
                    pattern.lower() in name.lower() for pattern in patterns
                )]
            if evidence:
                behaviors.append({
                    "id": behavior_id,
                    "title": title,
                    "description": description,
                    "evidence": evidence[:20],
                })

        strings = [value for value in all_strings if value]
        http_method_literals = sorted(set(
            value.upper()
            for value in strings
            if value.upper() in ("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH")
        ))
        obfuscation = _obfuscation_analysis(
            declared_class_names, all_declared_methods, strings, parsed_count
        )
        network_indicators = _network_indicators(strings)
        dropper_patterns = (
            "java/io/FileOutputStream",
            "java/nio/file/Files.copy",
            "java/nio/file/Files.write",
            "java/lang/ClassLoader.defineClass",
            "java/lang/Runtime.exec",
            "java/lang/ProcessBuilder",
        )
        dropper_apis = [
            reference for reference in references
            if any(pattern.lower() in reference.lower() for pattern in dropper_patterns)
        ]

        risk = "low"
        if len(behaviors) >= 3 or (
            network_apis and any(item["id"] in ("process_execution", "class_loading") for item in behaviors)
        ):
            risk = "elevated"
        elif behaviors or network_apis or network_indicators or payloads or obfuscation["detected"]:
            risk = "moderate"

        if parse_failures or resource_scan_incomplete:
            completeness = "partial"
        else:
            completeness = "complete"

        main_class = manifest.get("Main-Class")
        summary_parts = []
        if network_apis:
            summary_parts.append("{0} network API category/categories referenced".format(len(network_apis)))
        if network_indicators:
            summary_parts.append("{0} network indicator(s) embedded".format(len(network_indicators)))
        if payloads:
            summary_parts.append("{0} possible embedded payload file(s)".format(len(payloads)))
        if obfuscation["detected"]:
            summary_parts.append("obfuscation-like patterns found")
        summary = (
            "Static indicators: " + "; ".join(summary_parts) + "."
            if summary_parts else
            "No indicators matched the current static heuristics; this is not a clean bill of health."
        )

        return {
            "file": {
                "name": file_name,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            },
            "analysis": {
                "type": "static",
                "completeness": completeness,
                "risk_level": risk,
                "summary": summary,
                "not_a_verdict": True,
                "warnings": (
                    ["Some class files or the manifest could not be read."]
                    if parse_failures else []
                ) + (
                    ["Some text resources were too large or could not be read."]
                    if resource_scan_incomplete else []
                ),
            },
            "manifest": manifest,
            "resources": {
                "text_files_scanned": text_resources_scanned,
                "text_bytes_scanned": resource_text_bytes,
                "text_scan_incomplete": resource_scan_incomplete,
            },
            "classes": {
                "count": len(class_infos),
                "parsed": parsed_count,
                "parse_failures": parse_failures[:100],
                "main_class": main_class,
                "java_versions": sorted(java_versions),
            },
            "payload_drops": {
                "files": payloads[:100],
                "nested_archives": nested_archives[:100],
                "dropper_related_apis": dropper_apis[:50],
                "note": (
                    "Embedded files may be resources, not dropped payloads. Runtime dropping "
                    "cannot be confirmed by static analysis alone."
                ),
            },
            "network": {
                "api_references": network_apis,
                "indicators": network_indicators,
                "http_method_literals": http_method_literals,
                "note": (
                    "These are code references and embedded strings only. Sentinel does not "
                    "contact listed addresses or execute the JAR."
                ),
            },
            "behaviors": behaviors,
            "obfuscation": obfuscation,
            "limitations": [
                "Static analysis cannot confirm runtime behavior or prove a file is safe.",
                "Encrypted, generated, reflective, or downloaded code may not be visible here.",
                "Decompiler output is approximate and may not restore original names or logic.",
                "No antivirus engine or external reputation service is queried.",
            ],
        }
    finally:
        archive.close()


def validated_class_archive(data):
    archive, infos = _archive(data)
    output = io.BytesIO()
    count = 0
    try:
        class_infos = [
            info for info in infos
            if not info.is_dir() and info.filename.lower().endswith(".class")
        ]
        if not class_infos:
            raise AnalysisError("No Java class files were found in this JAR.")
        if len(class_infos) > MAX_CLASS_COUNT:
            raise AnalysisError("The JAR has more than 1,000 class files; decompilation is capped.")
        with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as safe_archive:
            for info in class_infos:
                path = info.filename.replace("\\", "/")
                if path.startswith("/") or any(part in ("", ".", "..") for part in path.split("/")):
                    continue
                if info.file_size > MAX_CLASS_BYTES:
                    continue
                try:
                    class_data = archive.read(info)
                except (RuntimeError, zipfile.BadZipFile):
                    continue
                safe_archive.writestr(path, class_data)
                count += 1
        if count == 0:
            raise AnalysisError("No safely readable Java class files were found.")
        return output.getvalue()
    finally:
        archive.close()
