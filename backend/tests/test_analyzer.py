import io
import struct
import unittest
import zipfile

from app.analyzer import AnalysisError, analyze_jar, parse_class, validated_class_archive


def _class_file():
    constants = []

    def utf8(value):
        encoded = value.encode("utf-8")
        constants.append(b"\x01" + struct.pack(">H", len(encoded)) + encoded)
        return len(constants)

    def class_constant(name_index):
        constants.append(b"\x07" + struct.pack(">H", name_index))
        return len(constants)

    def string_constant(value_index):
        constants.append(b"\x08" + struct.pack(">H", value_index))

    def name_and_type(name_index, descriptor_index):
        constants.append(b"\x0c" + struct.pack(">HH", name_index, descriptor_index))
        return len(constants)

    def method_reference(class_index, name_type_index):
        constants.append(b"\x0a" + struct.pack(">HH", class_index, name_type_index))

    this_name = utf8("sample/A")
    this_class = class_constant(this_name)
    socket_name = utf8("java/net/Socket")
    socket_class = class_constant(socket_name)
    method_name = utf8("connect")
    descriptor = utf8("()V")
    method_type = name_and_type(method_name, descriptor)
    method_reference(socket_class, method_type)
    url_index = utf8("http://203.0.113.8/upload?token=example")
    string_constant(url_index)
    class_bytes = (
        b"\xca\xfe\xba\xbe"
        + struct.pack(">HHH", 0, 52, len(constants) + 1)
        + b"".join(constants)
        + struct.pack(">HHHHHHH", 0x0021, this_class, 0, 0, 0, 0, 0)
    )
    return class_bytes


def _jar(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, value in entries.items():
            archive.writestr(name, value)
    return buffer.getvalue()


class AnalyzerTests(unittest.TestCase):
    def test_extracts_network_references_and_embedded_payloads(self):
        report = analyze_jar(
            _jar({
                "sample/A.class": _class_file(),
                "assets/run.ps1": b"Write-Output 'resource'",
                "config.properties": (
                    b"endpoint=https://control.example/api?key=hidden\n"
                    b"backup=https://[2001:db8::1]/api"
                ),
            }),
            "sample.jar",
        )

        self.assertEqual(report["network"]["indicators"], [
            {"value": "2001:db8::1", "type": "IP address"},
            {"value": "203.0.113.8", "type": "IP address"},
            {"value": "http://203.0.113.8", "type": "URL origin"},
            {"value": "https://[2001:db8::1]", "type": "URL origin"},
            {"value": "https://control.example", "type": "URL origin"},
        ])
        self.assertTrue(report["network"]["api_references"])
        self.assertEqual(report["payload_drops"]["files"][0]["path"], "assets/run.ps1")
        self.assertEqual(report["resources"]["text_files_scanned"], 2)
        self.assertTrue(report["analysis"]["not_a_verdict"])

    def test_class_parser_extracts_declared_name_and_member_reference(self):
        parsed = parse_class(_class_file())

        self.assertEqual(parsed["class_name"], "sample/A")
        self.assertIn("java/net/Socket.connect", parsed["member_references"])

    def test_bad_archive_is_rejected(self):
        with self.assertRaises(AnalysisError):
            analyze_jar(b"not a zip", "bad.jar")

    def test_decompiler_input_omits_non_class_resources(self):
        sanitized = validated_class_archive(_jar({
            "sample/A.class": _class_file(),
            "assets/run.ps1": b"not copied to decompiler",
            "../escape.class": _class_file(),
        }))
        with zipfile.ZipFile(io.BytesIO(sanitized)) as archive:
            self.assertEqual(archive.namelist(), ["sample/A.class"])


if __name__ == "__main__":
    unittest.main()
