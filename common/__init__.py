"""
common -- Shared utility package for all agents

Module list:
  async_compat    Centralized application of nest_asyncio
  auth            JWT authentication / RBAC / password hashing (argon2)
  audit_logger    Audit logging (SQLite + JSON, HMAC signing, rotation)
  audit_models    Audit log data models (AuditActionType, AuditResult, etc.)
  a2a_utils       A2A inter-agent communication helper (retry, circuit breaker)
  backup_manager  Automatic backup of SQLite databases
  cache_stats     Cache statistics management
  circuit_breaker Circuit breaker pattern (CLOSED/OPEN/HALF_OPEN)
  constants       Shared constants (ports, timeouts, URLs, model settings, etc.)
  encryption      Data encryption utilities
  errors          Custom exceptions + ErrorResponse standard error response
  logging_config  Log configuration / log_console() console output
  mitre_index     High-speed index for MITRE ATT&CK data
  nmap_utils      Nmap output parser / risk level assessment / nmap availability check
  report_manager  Report saving / trend analysis
  retry           Retry decorator
  settings        Pydantic BaseSettings (environment variable management)
  user_manager    User CRUD (SQLite) / password complexity validation
  validators      Input validation (target, ports, scan_type, log_path)
"""
