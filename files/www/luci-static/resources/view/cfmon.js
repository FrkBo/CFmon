'use strict';
'require view';
'require ui';
'require uci';
'require form';

return view.extend({
	load: function() {
		return uci.load('cfmon');
	},

	render: function() {
		var s, o;
		var m = new form.Map('cfmon', _('CFmon'),
			_('Monitor the connection tracking table for connections to '
			  + 'the domains below and keep the nftables sets in sync. '
			  + 'Each named list produces its own output files in '
			  + '/etc/luci-uploads and its own nft set pair (fw4). '
			  + 'Changes take effect immediately (the daemon reloads on save).'));

		/* Global settings: named section 'globals' (config globals
		 * 'globals'). Do NOT set s.anonymous here: NamedSection binds
		 * by section-id, and anonymous=true would make the form look
		 * for an anonymous section instead, rendering every option
		 * null even though the config has values. */
		s = m.section(form.NamedSection, 'globals', 'globals',
			_('Global settings'));

		o = s.option(form.Value, 'interval', _('Check interval (seconds)'),
			_('Seconds between connection tracking scans. '
			  + 'Accepted values: 10 to 10000. Default: 60.'));
		o.datatype = 'uinteger';
		o.default = 60;
		/* empty = use the default (the daemon falls back to 60);
		 * range checks apply to any value that is entered */
		o.validate = function(section_id, value) {
			if (value === null || value === undefined || value === '')
				return true;
			var iv = parseInt(value, 10);

			if (isNaN(iv) || iv < 10 || iv > 10000)
				return _('Interval must be between 10 and 10000 seconds');
			return true;
		};

		o = s.option(form.Value, 'log_limit', _('Log limit (lines per cycle)'),
			_('Maximum detailed per-IP syslog lines per cycle. '
			  + 'Further identifications in the same cycle are '
			  + 'counted and reported in a single summary line. '
			  + 'Accepted values: 0 to 512 (0 disables the detailed '
			  + 'lines entirely). Default: 20.'));
		o.datatype = 'uinteger';
		o.default = 20;
		/* empty = use the default (the daemon falls back to 20) */
		o.validate = function(section_id, value) {
			if (value === null || value === undefined || value === '')
				return true;
			var ll = parseInt(value, 10);

			if (isNaN(ll) || ll < 0 || ll > 512)
				return _('Log limit must be between 0 and 512');
			return true;
		};

		o = s.option(form.Value, 'out_limit', _('Output file size limit (bytes)'),
			_('Maximum size of each output file. When exceeded, the '
			  + 'same number of oldest entries as were appended that '
			  + 'cycle are dropped (rotation) and the nft sets are '
			  + 'rebuilt from the file. Accepted values: 1024 to '
			  + '1048576. Default: 16384 (16 KB).'));
		o.datatype = 'uinteger';
		o.default = 16384;
		/* empty = use the default (the daemon falls back to 16384) */
		o.validate = function(section_id, value) {
			if (value === null || value === undefined || value === '')
				return true;
			var ol = parseInt(value, 10);

			if (isNaN(ol) || ol < 1024 || ol > 1048576)
				return _('Output file size limit must be between 1024 and 1048576 bytes');
			return true;
		};

		/* log level dropdown */
		o = s.option(form.ListValue, 'loglevel', _('Log level'),
			_('quiet: no syslog output (except errors). '
			  + 'basic: one line per interval with the number of new '
			  + 'identified connections, plus one line per newly '
			  + 'identified connection naming the IP address and its '
			  + 'domain (rate-limited by the log limit above). '
			  + 'full: basic, plus nft set updates.'));
		o.value('quiet', _('quiet (no logging)'));
		o.value('basic', _('basic (per-interval summary)'));
		o.value('full', _('full (per-IP details)'));
		o.default = 'basic';
		o.required = true;

		/* subnet filter toggle */
		o = s.option(form.Flag, 'subnet_filter', _('Subnet filter'),
			_('When enabled (default), IPs written to the output '
			  + 'files and nft sets are collapsed to their subnet: '
			  + '/24 for IPv4, /64 for IPv6. Whole CDN subnets are '
			  + 'blocked instead of single hosts. Disable to write '
			  + 'individual IPs.'));
		o.default = '1';

		/* Named lists: add via "Add", remove via the trash icon */
		s = m.section(form.TypedSection, 'list', _('Monitored lists'),
			_('Each list has a name and one or more domains. The name is '
			  + 'used for the output files /etc/luci-uploads/<name>_ipv4.txt '
			  + 'and _ipv6.txt, and for the nft sets <name>_v4 / <name>_v6.'));
		s.anonymous = true;
		s.addremove = true;
		s.sortable = true;

		o = s.option(form.Value, 'name', _('List name'),
			_('Used as filename and nft set name. Only letters, digits, '
			  + 'underscores and hyphens (max 31 characters). Must be '
			  + 'unique (case-insensitive).'));
		o.datatype = 'and("maxlength(31)", regpath("^[A-Za-z0-9_-]+$"))';
		o.required = true;
		/* the datatype covers format, but not emptiness of a freshly
		 * added (untouched) row, nor uniqueness: names become filenames
		 * and nft identifiers, and the filesystem is case-insensitive,
		 * so compare case-insensitively across all list sections */
		o.validate = function(section_id, value) {
			var name = (value || '').trim();

			if (!name)
				return _('List name must not be empty');

			/* names become filenames and nft identifiers: only
			 * letters, digits, dash and underscore, max 31 chars
			 * (same rule the daemon enforces) */
			if (name.length > 31 || !/^[A-Za-z0-9_-]+$/.test(name))
				return _('List name "%s" is invalid: use only letters, '
				       + 'digits, dashes and underscores, max 31 characters', name);

			var sections = uci.sections('cfmon', 'list'), i, other;
			for (i = 0; i < sections.length; i++) {
				other = sections[i];
				if (other['.name'] === section_id)
					continue;
				if ((other.name || '').trim().toLowerCase() === name.toLowerCase())
					return _('List name "%s" is already used by another list', name);
			}
			return null;
		};

		/* uci validation only runs on Save & Apply; also block the
		 * apply outright when any list has an empty name or no
		 * domains, so an untouched row added via Add cannot reach
		 * the config */
		s.handleApply = function(section_id, e) {
			var sections = uci.sections('cfmon', 'list'), i, j, name, domains, n;

			for (i = 0; i < sections.length; i++) {
				name = (sections[i].name || '').trim();
				if (!name) {
					ui.addError('cfmon',
						_('Every list needs a name - fill in the empty List name field before saving'));
					return false;
				}

				/* the DynamicList always shows one empty row for a new
				 * entry: count only non-empty domains and error only
				 * when a list has none at all */
				domains = Array.isArray(sections[i].domain)
					        ? sections[i].domain : [];
				n = 0;
				for (j = 0; j < domains.length; j++) {
					if ((domains[j] || '').trim())
						n++;
				}
				if (n === 0) {
					ui.addError('cfmon',
						_('List "%s" needs at least one domain - add one before saving', name));
					return false;
				}
			}
			return true;
		};

		/* Domains per list: DynamicList gives add/remove row buttons */
		o = s.option(form.DynamicList, 'domain', _('Domains'),
			_('One domain per row. An IP matches when its reverse DNS '
			  + '(PTR) record equals a domain or is a subdomain of it, '
			  + 'e.g. cloudfront.net matches '
			  + 'server-13-249-160-15.fra60.r.cloudfront.net.'));
		/* no optional=false and no datatype here: the framework
		 * applies the required check and the datatype to the
		 * DynamicList value including the always-present empty
		 * add-new row, which errors even when the list already
		 * has domains. validate below enforces the rules on the
		 * non-empty entries only. */
		o.validate = function(section_id, value) {
			var domains = [], i, d;

			if (Array.isArray(value))
				domains = value;
			else if (typeof value === 'string' && value.trim())
				domains = [value];

			/* the only emptiness rule: the list must provide at
			 * least one domain; empty rows are the add-new
			 * prompt and are ignored */
			for (i = 0; i < domains.length; i++) {
				if ((domains[i] || '').trim())
					break;
			}
			if (i === domains.length)
				return _('Each list needs at least one domain');

			/* hostname format, checked on the filled entries only
			 * (same shape as the datatype, minus the empty row) */
			for (i = 0; i < domains.length; i++) {
				d = (domains[i] || '').trim();
				if (d && !/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$/.test(d))
					return _('Domain "%s" is not a valid hostname', d);
			}

			return null;
		};

		return m.render();
	}
});
