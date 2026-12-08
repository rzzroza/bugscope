"""Module registry — one module per check category.

Implemented modules are those whose class sets `implemented = True`:
Phase 1 passive (`recon`, `config`, `tls`, `waf`) and the Phase 2 active
batches (`open_redirect`, `graphql`, `xss`, `sqli`, `ssti`,
`parameter_pollution`, `ssrf`, `xxe`, `csrf`, `jwt`, `oauth`, `idor`,
`api_security`, `file_upload`). All Phase 2 categories are now
implemented. Remaining Phase 3 modules exist as documented
stubs: they appear in --list-modules and are reported as skipped until
their active checks are implemented. This keeps every scan honest
about coverage.
"""

from __future__ import annotations

from bugscope.modules.api_abuse import ApiAbuseModule
from bugscope.modules.api_security import ApiSecurityModule
from bugscope.modules.base import BaseModule
from bugscope.modules.business_logic import BusinessLogicModule
from bugscope.modules.config import ConfigModule
from bugscope.modules.crypto import CryptoModule
from bugscope.modules.coep import CoepModule
from bugscope.modules.csrf import CsrfModule
from bugscope.modules.deserialization import DeserializationModule
from bugscope.modules.file_upload import FileUploadModule
from bugscope.modules.graphql import GraphqlModule
from bugscope.modules.idor import IdorModule
from bugscope.modules.jwt import JwtModule
from bugscope.modules.oauth import OauthModule
from bugscope.modules.open_redirect import OpenRedirectModule
from bugscope.modules.parameter_pollution import ParameterPollutionModule
from bugscope.modules.race_condition import RaceConditionModule
from bugscope.modules.rce import RceModule
from bugscope.modules.recon import ReconModule
from bugscope.modules.request_smuggling import RequestSmugglingModule
from bugscope.modules.sqli import SqliModule
from bugscope.modules.ssrf import SsrfModule
from bugscope.modules.ssti import SstiModule
from bugscope.modules.tls import TlsModule
from bugscope.modules.waf import WafModule
from bugscope.modules.xss import XssModule
from bugscope.modules.xxe import XxeModule

_ALL: list[BaseModule] = [
    ReconModule(), ConfigModule(), TlsModule(), WafModule(),
    CoepModule(), SqliModule(), XssModule(), SsrfModule(), SstiModule(), XxeModule(),
    IdorModule(), FileUploadModule(), RceModule(), DeserializationModule(),
    RaceConditionModule(), RequestSmugglingModule(), OpenRedirectModule(),
    ParameterPollutionModule(), GraphqlModule(), BusinessLogicModule(),
    ApiSecurityModule(), ApiAbuseModule(), JwtModule(), OauthModule(),
    CsrfModule(), CryptoModule(),
]

MODULES: dict[str, BaseModule] = {m.name: m for m in _ALL}


def implemented_modules() -> dict[str, BaseModule]:
    return {n: m for n, m in MODULES.items() if m.implemented}


def passive_modules() -> dict[str, BaseModule]:
    """Phase-1 modules — safe to run by default."""
    return {n: m for n, m in implemented_modules().items() if m.phase == 1}


def active_modules() -> dict[str, BaseModule]:
    """Phase >= 2 implemented modules — require --active on the CLI."""
    return {n: m for n, m in implemented_modules().items() if m.phase >= 2}
