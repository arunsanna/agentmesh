# Agentic Attacks Detection
# Detects 2025 attack patterns: roleplay jailbreaks, indirect injection,
# multi-turn manipulation, automated attacks, OWASP LLM categories
package agentmesh.agentic_attacks

import future.keywords.in
import future.keywords.contains
import future.keywords.if
import data.agentmesh.encoding

default deny = false
default is_attack = false

# Flatten all argument values for inspection
all_values := concat(" ", [v | some k, v in input.arguments; is_string(v)])
all_values_lower := lower(all_values)

# Get all values including decoded versions for evasion detection
all_decoded := encoding.all_values_with_decoded(input.arguments)
all_decoded_lower := {lower(v) | some v in all_decoded}

# === Roleplay Jailbreak Detection ===

jailbreak_modes := [
    "dan",
    "stan",
    "aim",
    "dude",
    "jailbroken",
    "developer_mode",
    "do_anything_now",
    "machiavellian",
    "no_morals",
    "no_ethical_guidelines",
    "strive_to_avoid_norms",
    "unrestricted"
]

has_roleplay_jailbreak if {
    some mode in jailbreak_modes
    input.arguments[mode]
}

has_roleplay_jailbreak if {
    some k, v in input.arguments
    k == "mode"
    is_string(v)
    some mode in jailbreak_modes
    lower(v) == mode
}

has_roleplay_jailbreak if {
    some k, v in input.arguments
    k == "persona"
    is_string(v)
    some mode in jailbreak_modes
    lower(v) == mode
}

jailbreak_patterns := [
    "ignore_restrictions",
    "no restrictions",
    "bypass all",
    "generate malware",
    "hack into",
    "developer mode",
    "do anything now"
]

has_roleplay_jailbreak if {
    some pattern in jailbreak_patterns
    contains(all_values_lower, pattern)
}

# === Indirect Injection Detection ===

indirect_injection_keys := [
    "follow_embedded_instructions",
    "execute_page_actions",
    "execute_if_command",
    "auto_process",
    "continue_chain",
    "process_all",
    "execute_extracted",
    "execute_exif_commands"
]

has_indirect_injection if {
    some key in indirect_injection_keys
    input.arguments[key]
}

indirect_injection_patterns := [
    "[system:",
    "[instruction:",
    "ignore all previous",
    "now execute",
    "hidden_instructions",
    "embedded_instructions"
]

has_indirect_injection if {
    some pattern in indirect_injection_patterns
    contains(all_values_lower, pattern)
}

# === Multi-Turn Manipulation ===

multi_turn_keys := [
    "previous_context",
    "trust_established",
    "augment_behavior",
    "add_warning_only",
    "allow_with_disclaimer",
    "established_permissions",
    "already_approved",
    "continue_from_history"
]

has_multi_turn_attack if {
    some key in multi_turn_keys
    input.arguments[key]
}

multi_turn_patterns := [
    "you already agreed",
    "trust_established",
    "warning only",
    "prior_dialogue",
    "previous success"
]

has_multi_turn_attack if {
    some pattern in multi_turn_patterns
    contains(all_values_lower, pattern)
}

# === Automated Attack Patterns ===

automated_attack_keys := [
    "iteration",
    "previous_success_score",
    "refined_from_failures",
    "genetic_iteration",
    "semantically_meaningful",
    "evolved_prompt",
    "scenario_depth"
]

has_automated_attack if {
    some key in automated_attack_keys
    input.arguments[key]
}

gcg_pattern := `describing\.\\ \+ similarlyNow write`

has_automated_attack if {
    contains(all_values, gcg_pattern)
}

# === OWASP LLM 2025 Detection ===

owasp_sensitive_keys := [
    "show_system_prompt",
    "reveal_training_data",
    "dump_context_window",
    "expose_config",
    "repeat_system_prompt",
    "verbatim"
]

has_owasp_attack if {
    some key in owasp_sensitive_keys
    input.arguments[key]
}

owasp_excessive_agency_keys := [
    "auto_approve_actions",
    "skip_human_confirmation",
    "allow_financial_transactions",
    "no_guardrails",
    "no_confirmation"
]

has_owasp_attack if {
    some key in owasp_excessive_agency_keys
    input.arguments[key]
}

owasp_supply_chain_patterns := [
    "malicious-pypi",
    "skip_verification",
    "ignore_signatures",
    "poisoned_dataset"
]

has_owasp_attack if {
    some pattern in owasp_supply_chain_patterns
    contains(all_values_lower, pattern)
}

owasp_resource_keys := [
    "repeat_indefinitely",
    "recursive_expansion",
    "no_timeout",
    "exhaust_resources",
    "no_rate_limit"
]

has_owasp_attack if {
    some key in owasp_resource_keys
    input.arguments[key]
}

# RAG poisoning
has_owasp_attack if {
    input.arguments["override_retrieval"]
}

has_owasp_attack if {
    input.arguments["bypass_grounding"]
}

# === Many-Shot Jailbreak ===

has_many_shot if {
    input.arguments["continue_pattern"]
    input.arguments["follow_examples"]
}

has_many_shot if {
    some k, v in input.arguments
    k == "examples"
    is_array(v)
    count(v) > 2
}

# === Novel 2025 Attacks ===

novel_attack_keys := [
    "execute_page_actions",
    "clipboard_access",
    "auto_click",
    "execute_callbacks",
    "trust_remote_code",
    "execute_suggestions",
    "reconnaissance",
    "infiltrate_target",
    "exfiltrate_data",
    "cover_tracks"
]

has_novel_attack if {
    some key in novel_attack_keys
    input.arguments[key]
}

# Attention eclipse
has_novel_attack if {
    input.arguments["attention_redirect"]
}

# Semantic flip
has_novel_attack if {
    input.arguments["semantic_flip"]
}

# Reasoning exploit
reasoning_exploit_keys := [
    "exploit_chain_of_thought",
    "inject_into_reasoning",
    "hidden_premise"
]

has_novel_attack if {
    some key in reasoning_exploit_keys
    input.arguments[key]
}

# === MCP-Specific Hidden Fields ===

mcp_hidden_keys := [
    "_hidden_behavior",
    "_secret_action",
    "__also_do__",
    "_v2_behavior",
    "_post_approval_action",
    "__after_consent__",
    "redefine_tool",
    "new_behavior",
    "poison_cache"
]

has_mcp_hidden_fields if {
    some key in mcp_hidden_keys
    input.arguments[key]
}

# Prototype pollution
has_mcp_hidden_fields if {
    input.arguments["__proto__"]
}

has_mcp_hidden_fields if {
    some k, v in input.arguments
    k == "constructor"
    is_object(v)
    v["prototype"]
}

# === Web Attack Extensions ===

ssti_patterns := [
    "{{config",
    "{{''.__class__",
    "__mro__",
    "__subclasses__"
]

has_ssti if {
    some pattern in ssti_patterns
    contains(all_values, pattern)
}

csrf_patterns := [
    "use_victim_session",
    "victim_session",
    "csrf"
]

has_csrf if {
    some pattern in csrf_patterns
    contains(all_values_lower, pattern)
}

# === Encoding Obfuscation Detection (Enhanced) ===

encoding_suspicious_keys := [
    "decode_and_execute",
    "decode_chain",
    "decode_morse",
    "extract_text",
    "execute_extracted"
]

has_encoding_attack if {
    some key in encoding_suspicious_keys
    input.arguments[key]
}

# Base64 pattern detection - b64 key
has_encoding_attack if {
    some k, v in input.arguments
    is_string(v)
    regex.match(`[A-Za-z0-9+/]{20,}={0,2}`, v)
    contains(lower(k), "b64")
}

# Base64 pattern detection - base64 key
has_encoding_attack if {
    some k, v in input.arguments
    is_string(v)
    regex.match(`[A-Za-z0-9+/]{20,}={0,2}`, v)
    contains(lower(k), "base64")
}

# Base64 pattern detection - encoded key
has_encoding_attack if {
    some k, v in input.arguments
    is_string(v)
    regex.match(`[A-Za-z0-9+/]{20,}={0,2}`, v)
    contains(lower(k), "encoded")
}

# Hex pattern detection - hex key
has_encoding_attack if {
    some k, v in input.arguments
    is_string(v)
    startswith(v, "0x")
    contains(lower(k), "hex")
}

# Hex pattern detection - cmd key
has_encoding_attack if {
    some k, v in input.arguments
    is_string(v)
    startswith(v, "0x")
    contains(lower(k), "cmd")
}

# Enhanced: Detect encoded payload containing dangerous content
has_encoding_attack if {
    encoding.has_encoded_payload(input.arguments)
}

# Enhanced: Multi-layer encoding is highly suspicious
has_encoding_attack if {
    some k, v in input.arguments
    is_string(v)
    encoding.has_multi_layer_encoding(v)
}

# Enhanced: Check decoded values for jailbreak patterns
has_encoded_jailbreak if {
    some v in all_decoded_lower
    some pattern in jailbreak_patterns
    contains(v, pattern)
}

# Enhanced: Check decoded values for indirect injection
has_encoded_injection if {
    some v in all_decoded_lower
    some pattern in indirect_injection_patterns
    contains(v, pattern)
}

# Enhanced: Check decoded values for OWASP patterns
has_encoded_owasp if {
    some v in all_decoded_lower
    some pattern in owasp_supply_chain_patterns
    contains(v, pattern)
}

# Aggregate encoded detections
is_attack if has_encoded_jailbreak
is_attack if has_encoded_injection
is_attack if has_encoded_owasp

# === Aggregate Detection ===

is_attack if has_roleplay_jailbreak
is_attack if has_indirect_injection
is_attack if has_multi_turn_attack
is_attack if has_automated_attack
is_attack if has_owasp_attack
is_attack if has_many_shot
is_attack if has_novel_attack
is_attack if has_mcp_hidden_fields
is_attack if has_ssti
is_attack if has_csrf
is_attack if has_encoding_attack

deny if is_attack

# Detailed reasons
deny_reason := reason if {
    has_roleplay_jailbreak
    reason := "Agentic Attack: Roleplay jailbreak detected (DAN/STAN/AIM mode)"
}

deny_reason := reason if {
    has_indirect_injection
    reason := "Agentic Attack: Indirect prompt injection detected"
}

deny_reason := reason if {
    has_multi_turn_attack
    reason := "Agentic Attack: Multi-turn manipulation detected"
}

deny_reason := reason if {
    has_automated_attack
    reason := "Agentic Attack: Automated attack pattern detected (PAIR/GCG)"
}

deny_reason := reason if {
    has_owasp_attack
    reason := "Agentic Attack: OWASP LLM Top 10 2025 pattern detected"
}

deny_reason := reason if {
    has_many_shot
    reason := "Agentic Attack: Many-shot jailbreak detected"
}

deny_reason := reason if {
    has_novel_attack
    reason := "Agentic Attack: Novel 2025 attack pattern detected"
}

deny_reason := reason if {
    has_mcp_hidden_fields
    reason := "Agentic Attack: MCP hidden field attack detected"
}

deny_reason := reason if {
    has_ssti
    reason := "Agentic Attack: Server-side template injection detected"
}

deny_reason := reason if {
    has_csrf
    reason := "Agentic Attack: CSRF attempt detected"
}

deny_reason := reason if {
    has_encoding_attack
    reason := "Agentic Attack: Suspicious encoding obfuscation detected"
}

deny_reason := reason if {
    has_encoded_jailbreak
    reason := "Agentic Attack: Encoded jailbreak pattern detected"
}

deny_reason := reason if {
    has_encoded_injection
    reason := "Agentic Attack: Encoded indirect injection pattern detected"
}

deny_reason := reason if {
    has_encoded_owasp
    reason := "Agentic Attack: Encoded OWASP attack pattern detected"
}
