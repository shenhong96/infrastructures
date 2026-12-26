{
  "subject": {"commonName": {{ toJson (index .names 0) }}},
  "dnsNames": {{ toJson .names }},
  "keyUsage": ["digitalSignature"],
  "extKeyUsage": {{ toJson .usage }}
}
