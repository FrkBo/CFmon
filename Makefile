include $(TOPDIR)/rules.mk

PKG_NAME:=cfmon
PKG_VERSION:=1.0
PKG_RELEASE:=3

PKG_MAINTAINER:=Frank Boerkamp <frankboerkamp@gmail.com>
PKG_LICENSE:=MIT

include $(INCLUDE_DIR)/package.mk

# LuCI UI dependencies (OpenWrt 24.10+/25.x):
#   luci-base     - core JS framework (view.extend, form.Map, uci)
#   luci-mod-rpc  - rpcd-based JSON-RPC backend the views talk to
#   luci-mod-admin-full pulls in both plus the admin UI; depending on
#   the individual packages keeps cfmon usable on slim images that
#   still ship luci-base + luci-mod-rpc.
define Package/cfmon
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Monitor conntrack for CDN domains and populate nft sets
  DEPENDS:=+nftables-json +luci-base +luci-mod-rpc +rpcd
endef

define Package/cfmon/description
  Monitors the netfilter connection tracking table for TCP/UDP
  connections to configured CDN domains (reverse-DNS matched),
  appends observed IPs to per-list, per-family files in
  /etc/luci-uploads and keeps nftables sets in the fw4 table in
  sync. Configured via UCI in /etc/config/cfmon, with a LuCI page
  under Network -> CFmon.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./cfmon.c $(PKG_BUILD_DIR)/
	$(CP) ./files $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CFLAGS) -o $(PKG_BUILD_DIR)/cfmon \
		$(PKG_BUILD_DIR)/cfmon.c
endef

# The build system copies $(PKG_BUILD_DIR)/files into the package
# (files/etc/... -> /etc/..., files/www/... -> /www/..., and
# files/root/... -> /...), which Build/Prepare above stages; so only
# the compiled binary needs an explicit install step here.
define Package/cfmon/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/cfmon $(1)/usr/bin/cfmon
endef

define Package/cfmon/postinst
	# enable the service on first install
	/etc/init.d/cfmon enable
endef

$(eval $(call BuildPackage,cfmon))
