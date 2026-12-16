"""Pure telemetry parsers (str -> typed models, zero I/O)."""

from hisense_spy.parsers.activity import parse_activity_services, parse_activity_top
from hisense_spy.parsers.appops import parse_appops_query
from hisense_spy.parsers.apps import (
    parse_meminfo_by_package,
    parse_ps_rss_by_package,
    parse_usagestats_by_package,
)
from hisense_spy.parsers.connectivity import parse_connectivity
from hisense_spy.parsers.jobs import parse_jobscheduler
from hisense_spy.parsers.media import parse_media_sessions
from hisense_spy.parsers.netstats import parse_netstats_checkin
from hisense_spy.parsers.packages import parse_package_names, parse_packages
from hisense_spy.parsers.power import parse_power
from hisense_spy.parsers.proc_net import parse_proc_net
from hisense_spy.parsers.settings import parse_settings
from hisense_spy.parsers.vitals import (
    VitalsTracker,
    parse_df_kb,
    parse_proc_loadavg,
    parse_proc_meminfo,
    parse_proc_net_dev,
    parse_proc_stat,
)

__all__ = [
    "parse_activity_services",
    "parse_activity_top",
    "parse_appops_query",
    "parse_meminfo_by_package",
    "parse_ps_rss_by_package",
    "parse_usagestats_by_package",
    "parse_connectivity",
    "parse_jobscheduler",
    "parse_media_sessions",
    "parse_netstats_checkin",
    "parse_package_names",
    "parse_packages",
    "parse_power",
    "parse_proc_net",
    "parse_settings",
    "VitalsTracker",
    "parse_df_kb",
    "parse_proc_loadavg",
    "parse_proc_meminfo",
    "parse_proc_net_dev",
    "parse_proc_stat",
]
