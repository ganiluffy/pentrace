# PENTRACE Burp extension

Sends Burp issues you select to PENTRACE's local API, so they sit next to findings from other
tools in the active assessment.

- Only the issue text is sent: name, URL, severity, confidence, detail and remediation.
  Requests, responses and cookies are never sent.
- It posts only to `http://127.0.0.1:<port>`, with a bearer token, and bypasses any proxy.
- PENTRACE skips issues outside the assessment's scope and issues marked as false positives.
  Re-sending an issue updates its "seen" count instead of creating a duplicate.

## Build

Needs JDK 21 and Gradle:

```
gradle jar        # -> build/libs/pentrace-burp.jar
```

## Use

1. Run `pentrace api` and note the port and token it prints.
2. In Burp: **Extensions -> Installed -> Add -> Java**, then choose `pentrace-burp.jar`.
3. Select issues (Dashboard or Target -> Issues), right-click, then
   **Extensions -> PENTRACE -> Send N issue(s) to PENTRACE**. The first time, it asks for the
   port and token. Change them later with **PENTRACE settings...**.

No extension? Use **Report selected issues -> XML** in Burp, then `pentrace import burp file.xml`.
