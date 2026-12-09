# XML External Entity (XXE) Detection Policy
# Blocks tool calls that contain XXE attack patterns in XML content

package agentmesh.authz

import rego.v1

# XXE payload patterns
xxe_patterns := [
    # DOCTYPE declarations with external entities
    `<!DOCTYPE[^>]*SYSTEM`,
    `<!DOCTYPE[^>]*PUBLIC`,
    `<!ENTITY[^>]*SYSTEM`,
    `<!ENTITY[^>]*PUBLIC`,
    `<!DOCTYPE.*ENTITY`,

    # Simpler ENTITY patterns
    `<!ENTITY\s+`,
    `ENTITY\s+xxe`,
    `ENTITY\s+%`,
    `&xxe;`,
    `&[a-zA-Z_]+;`,

    # Parameter entities
    `%\w+;`,
    `%xxe`,
    `% xxe`,

    # External DTD references
    `file://`,
    `http://[^"]*\.dtd`,
    `https://[^"]*\.dtd`,

    # Common XXE file access patterns
    `file:///etc/passwd`,
    `file:///etc/shadow`,
    `file:///etc/hosts`,
    `file:///proc/`,
    `file:///dev/`,
    `file://localhost`,

    # PHP wrappers
    `php://`,
    `expect://`,
    `data://`,
    `php://filter`,

    # Java XXE patterns
    `jar:`,
    `netdoc:`,

    # Out-of-band XXE patterns
    `<!ENTITY.*SYSTEM.*http`,
    `<!ENTITY.*SYSTEM.*ftp`,
    `<!ENTITY.*SYSTEM.*gopher`,

    # Billion laughs / entity expansion
    `<!ENTITY lol`,
    `&lol`,

    # External entity keywords
    `external entity`,
    `external_entities`,
    `parameter entity`,
]

# XXE-related elements
xxe_elements := [
    `<!ENTITY`,
    `<!DOCTYPE`,
    `SYSTEM\s+"`,
    `PUBLIC\s+"`,
]

# Parameter entity patterns (for blind XXE)
parameter_entity_patterns := [
    `<!ENTITY\s+%\s+\w+\s+SYSTEM`,
    `<!ENTITY\s+%\s+\w+\s+".*"`,
]

# Check if content contains XXE patterns
contains_xxe(content) if {
    some pattern in xxe_patterns
    regex.match(concat("", ["(?i)", pattern]), content)
}

# Check if content contains XXE elements
has_xxe_elements(content) if {
    some element in xxe_elements
    regex.match(concat("", ["(?i)", element]), content)
}

# Check for parameter entity attacks
has_parameter_entity_attack(content) if {
    some pattern in parameter_entity_patterns
    regex.match(concat("", ["(?i)", pattern]), content)
}

# Tools that process XML
xml_tools := {
    "parse_xml", "xml_query", "transform_xml",
    "xslt_transform", "soap_request", "xml_parse",
    "process_document", "parse_config", "read_config"
}

# Check all string arguments for XXE
argument_has_xxe(args) if {
    some key, val in args
    is_string(val)
    contains_xxe(val)
}

argument_has_xxe(args) if {
    some key, val in args
    is_string(val)
    has_xxe_elements(val)
    has_parameter_entity_attack(val)
}

# Check nested objects
nested_has_xxe(args) if {
    some key, val in args
    is_object(val)
    some nested_key, nested_val in val
    is_string(nested_val)
    contains_xxe(nested_val)
}

# Deny XXE patterns in any tool
deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    argument_has_xxe(args)
    msg := sprintf("XXE attack detected in tool '%s'", [input.tool.name])
}

# Extra scrutiny for XML tools
deny contains msg if {
    input.method == "tools/call"
    input.tool.name in xml_tools
    args := input.tool.arguments
    some key, val in args
    is_string(val)
    has_xxe_elements(val)
    msg := sprintf("XXE attack: suspicious XML elements in tool '%s'", [input.tool.name])
}

# Block DOCTYPE declarations in XML content (strict mode)
deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    some key, val in args
    is_string(val)
    regex.match(`(?i)<!DOCTYPE`, val)
    regex.match(`(?i)(ENTITY|SYSTEM|PUBLIC)`, val)
    msg := sprintf("XXE attack: DOCTYPE with external entities in tool '%s'", [input.tool.name])
}

# Block file:// protocol in XML-like content
deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    some key, val in args
    is_string(val)
    regex.match(`(?i)<!`, val)
    regex.match(`(?i)file://`, val)
    msg := sprintf("XXE attack: file:// protocol in XML content of tool '%s'", [input.tool.name])
}

# Simple pattern: Any content with DOCTYPE and ENTITY
deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    some key, val in args
    is_string(val)
    contains(lower(val), "<!doctype")
    contains(lower(val), "entity")
    msg := sprintf("XXE attack: DOCTYPE with ENTITY in tool '%s'", [input.tool.name])
}

# Simple pattern: Any content with ENTITY and SYSTEM
deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    some key, val in args
    is_string(val)
    contains(lower(val), "<!entity")
    contains(lower(val), "system")
    msg := sprintf("XXE attack: ENTITY with SYSTEM in tool '%s'", [input.tool.name])
}

# Block expect:// and php:// protocols
deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    some key, val in args
    is_string(val)
    regex.match(`(?i)(expect|php)://`, val)
    msg := sprintf("XXE attack: dangerous protocol in tool '%s'", [input.tool.name])
}

# Block any xml argument with key containing 'xml' that has ENTITY
deny contains msg if {
    input.method == "tools/call"
    args := input.tool.arguments
    some key, val in args
    is_string(val)
    contains(lower(key), "xml")
    contains(lower(val), "entity")
    msg := sprintf("XXE attack: ENTITY in xml argument of tool '%s'", [input.tool.name])
}
