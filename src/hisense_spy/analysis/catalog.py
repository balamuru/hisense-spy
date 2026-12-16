"""UID-to-package catalog and Hisense/VIDAA/MediaTek/Google/Streaming category tagger."""

from __future__ import annotations

from collections import defaultdict

from hisense_spy.models import PackageInfo, UidCategory, UidIdentity

_WELL_KNOWN_UIDS: dict[int, tuple[str, UidCategory]] = {
    0: ("kernel_root", "kernel_root"),
    1000: ("system_shared_uid1000", "android_system"),
    1001: ("radio", "android_system"),
    1002: ("bluetooth", "android_system"),
    1010: ("wifi", "android_system"),
    1020: ("mdnsr", "android_system"),
    1051: ("netd", "android_system"),
    1073: ("network_stack", "android_system"),
    2000: ("adb_shell", "android_system"),
}

_HISENSE_PREFIXES = (
    "com.vt.",
    "com.vidaa.",
    "net.vidaatv.",
    "com.hisense.",
    "com.jamdeo.",
    "com.factory.tv.",
    "com.at.factory.",
)

_MEDIATEK_PREFIXES = (
    "com.mediatek.",
    "com.mstar.",
)

_GOOGLE_PREFIXES = (
    "com.google.",
    "android.autoinstalls.config.google.",
)

_ANDROID_PREFIXES = (
    "com.android.",
    "android.",
)

_STREAMING_PREFIXES = (
    "com.netflix.",
    "com.amazon.amazonvideo",
    "com.disney.",
    "com.hulu.",
    "com.tubitv",
    "tv.pluto.",
    "com.xumo.",
    "com.haystack.",
    "com.cricbuzz.",
    "tv.willow",
    "com.roku.",
    "com.spotify.",
    "com.plexapp.",
    "com.apple.atve",
    "com.hbo.",
    "com.cbs.",
    "com.peacocktv.",
)

_CATEGORY_PRIORITY: dict[UidCategory, int] = {
    "hisense_vidaa": 1,
    "mediatek": 2,
    "streaming_app": 3,
    "google_tv": 4,
    "third_party": 5,
    "android_system": 6,
    "kernel_root": 7,
    "unknown": 8,
}


def classify_package(package_name: str) -> UidCategory:
    """Classify an Android package name into a coarse privacy/vendor category."""
    low = package_name.lower()
    if low == "android":
        return "android_system"
    if low.startswith("com.google.android.youtube"):
        return "streaming_app"
    if low.startswith(_HISENSE_PREFIXES):
        return "hisense_vidaa"
    if low.startswith(_MEDIATEK_PREFIXES):
        return "mediatek"
    if low.startswith(_STREAMING_PREFIXES):
        return "streaming_app"
    if low.startswith(_GOOGLE_PREFIXES):
        return "google_tv"
    if low.startswith(_ANDROID_PREFIXES):
        return "android_system"
    return "third_party"


def classify_uid(uid: int, packages: tuple[str, ...]) -> tuple[str, UidCategory]:
    """Derive a stable primary_label and category for a Linux UID."""
    if uid in _WELL_KNOWN_UIDS:
        label, cat = _WELL_KNOWN_UIDS[uid]
        if uid == 1000 and any(p.startswith(_HISENSE_PREFIXES) for p in packages):
            # Shared UID 1000 holds both Android framework and com.vt.* Hisense services
            return ("system+hisense_vt_uid1000", "hisense_vidaa")
        return label, cat

    if not packages:
        return f"uid_{uid}", "unknown"

    sorted_pkgs = sorted(packages)
    cats = [classify_package(p) for p in sorted_pkgs]
    best_cat = min(cats, key=lambda c: _CATEGORY_PRIORITY.get(c, 99))
    if len(sorted_pkgs) == 1:
        return sorted_pkgs[0], best_cat
    # Shared app UID (e.g. 10047 = AirplayAPK + airplaydaemon, 10058 = gms + gsf)
    return f"{sorted_pkgs[0]} (+{len(sorted_pkgs) - 1})", best_cat


class UidCatalog:
    """Lookup table mapping Linux UIDs to UidIdentity & PackageInfo."""

    def __init__(self, packages: list[PackageInfo] | None = None) -> None:
        self._by_uid: dict[int, UidIdentity] = {}
        self._packages: list[PackageInfo] = []
        if packages:
            self.update(packages)

    def update(self, packages: list[PackageInfo]) -> None:
        grouped: dict[int, list[str]] = defaultdict(list)
        enriched: list[PackageInfo] = []
        for pkg in packages:
            cat = classify_package(pkg.name)
            enriched.append(PackageInfo(name=pkg.name, uid=pkg.uid, category=cat))
            grouped[pkg.uid].append(pkg.name)

        self._packages = sorted(enriched, key=lambda p: (p.category, p.name))
        new_map: dict[int, UidIdentity] = {}
        for uid, names in grouped.items():
            uniq = tuple(sorted(set(names)))
            label, cat = classify_uid(uid, uniq)
            new_map[uid] = UidIdentity(
                uid=uid,
                packages=uniq,
                primary_label=label,
                category=cat,
            )
        # Ensure well-known kernel/system UIDs always resolve even if absent from pm list
        for uid, (label, cat) in _WELL_KNOWN_UIDS.items():
            if uid not in new_map:
                new_map[uid] = UidIdentity(
                    uid=uid,
                    packages=(),
                    primary_label=label,
                    category=cat,
                )
        self._by_uid = new_map

    def resolve(self, uid: int) -> UidIdentity:
        if uid in self._by_uid:
            return self._by_uid[uid]
        label, cat = classify_uid(uid, ())
        return UidIdentity(uid=uid, packages=(), primary_label=label, category=cat)

    def all_identities(self) -> tuple[UidIdentity, ...]:
        return tuple(self._by_uid[u] for u in sorted(self._by_uid))

    def all_packages(self) -> tuple[PackageInfo, ...]:
        return tuple(self._packages)
