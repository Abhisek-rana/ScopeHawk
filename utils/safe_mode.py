_safe_mode_enabled = True  


def set_safe_mode(enabled: bool) -> None:
    
    global _safe_mode_enabled
    _safe_mode_enabled = enabled

    if not enabled:
        print("[!] SAFE MODE DISABLED — intrusive checks (e.g. credential brute-force) "
              "will be attempted. Ensure this is explicitly authorized in the engagement scope.")


def is_safe_mode_enabled() -> bool:
    
    return _safe_mode_enabled


def is_intrusive_allowed() -> bool:
    
    return not _safe_mode_enabled