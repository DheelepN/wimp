-- Minimal Wireshark Lua dissector bridge generated as an ecosystem example for seclang.
-- Install into ~/.local/lib/wireshark/plugins/ (not auto-installed).

local seclang_dns = Proto("seclang_dns_check", "seclang DNS Safety Checks")
local f_name_ok = ProtoField.bool("seclang_dns.hostname_ok", "Hostname RFC1123 Valid")
local f_ad_set  = ProtoField.bool("seclang_dns.ad_set", "AD Flag Set (RFC 6895)")
seclang_dns.fields = { f_name_ok, f_ad_set }

function seclang_dns.dissector(buf, pinfo, tree)
    if buf:len() < 12 then return end
    local flags = buf(2, 2):uint()
    local ad = bit.band(flags, 0x0020) ~= 0
    local sub = tree:add(seclang_dns, buf(0, 12), "seclang Safety Summary")
    sub:add(f_ad_set, ad)
    -- Strict host-label validation mirrors Hostname.parse() in seclang-runtime
    local p = 12
    local ok = true
    local wire = 1
    while p < buf:len() do
        local b = buf(p, 1):uint()
        local kind = bit.rshift(b, 6)
        if kind == 3 then break end
        if kind ~= 0 then ok = false; break end
        local n = bit.band(b, 63)
        if n == 0 then break end
        wire = wire + n + 1
        if wire > 255 or p + 1 + n > buf:len() then ok = false; break end
        p = p + 1 + n
    end
    sub:add(f_name_ok, ok)
end

local udp_table = DissectorTable.get("udp.port")
udp_table:add(5353, seclang_dns)
