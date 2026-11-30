require electron-gn.inc

RPROVIDES:${PN} = "electron"

REQUIRED_DISTRO_FEATURES = "wayland"

DEPENDS += "\
        libnotify \
        at-spi2-atk \
        virtual/egl \
        virtual/libgbm \
        wayland \
        wayland-native \
        libffi \
        gtk+3 \
"

GN_ARGS += '\
        ${PACKAGECONFIG_CONFARGS} \
        use_ozone=true \
        ozone_auto_platforms=false \
        ozone_platform_headless=true \
        ozone_platform_wayland=true \
        use_system_wayland_scanner=false \
        use_xkbcommon=true \
        use_system_libwayland=false \
        use_system_minigbm=true \
        use_system_libffi=true \
        use_bundled_fontconfig=false \
        override_electron_version="${PV}" \
        import("//electron/build/args/release.gn") \
'

# Passed by /usr/bin/electron. Without --ozone-platform, Electron uses Wayland
# only when XDG_SESSION_TYPE=wayland and the headless platform otherwise.
CHROMIUM_EXTRA_ARGS:append = " --ozone-platform=wayland"
