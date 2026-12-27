include $(TOPDIR)/rules.mk

PKG_NAME:=cfmon
PKG_VERSION:=1.0
PKG_RELEASE:=1

PKG_MAINTAINER:=Frank Boerkamp <frankboerkamp@gmail.com>
PKG_LICENSE:=MIT

include $(INCLUDE_DIR)/package.mk

define Package/cfmon
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Monitor conntrack for CDN domains and populate nft sets
  DEPENDS:=+nftables-json
endef

define Package/cfmon/description
  Monitors the netfilter connection tracking table for TCP/UDP
  connections to configured CDN domains (reverse-DNS matched),
  appends observed IPs to per-list, per-family files in
  /etc/luci-uploads and keeps nftables sets in the fw4 table in
  sync. Configured via UCI in /etc/config/cfmon.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./cfmon.c $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CFLAGS) -o $(PKG_BUILD_DIR)/cfmon \
		$(PKG_BUILD_DIR)/cfmon.c
endef

define Package/cfmon/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/cfmon $(1)/usr/bin/cfmon
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./etc/init.d/cfmon $(1)/etc/init.d/cfmon
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./etc/config/cfmon $(1)/etc/config/cfmon
endef

define Package/cfmon/postinst
	# enable the service on first install
	/etc/init.d/cfmon enable
endef

$(eval $(call BuildPackage,cfmon))
