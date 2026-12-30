-- Format HAProxy's validated peer chain for RFC 9440. The leaf is provided
-- separately by ssl_c_der. HAProxy/OpenSSL performs certificate validation.
local function format_chain(txn, der)
    local certificates = {}
    local offset = 1
    while offset <= #der do
        if #certificates >= 8 or der:byte(offset) ~= 0x30 then
            return nil
        end
        local length = der:byte(offset + 1)
        if not length then
            return nil
        end
        local header = 2
        if length >= 0x80 then
            local count = length - 0x80
            if count == 0 or count > 3 or not der:byte(offset + 1 + count) or der:byte(offset + 2) == 0 then
                return nil
            end
            length = 0
            for index = 1, count do
                length = length * 256 + der:byte(offset + 1 + index)
            end
            if length < 0x80 then
                return nil
            end
            header = header + count
        end
        local last = offset + header + length - 1
        if length == 0 or last > #der then
            return nil
        end
        local certificate = der:sub(offset, last)
        certificates[#certificates + 1] = ":" .. txn.sc:base64(certificate) .. ":"
        offset = last + 1
    end
    return table.concat(certificates, ", ")
end

core.register_action("forward_client_chain", { "http-req" }, function(txn)
    local der = txn.f:ssl_c_chain_der()
    if not der or #der == 0 then
        return
    end
    if #der > 49152 then
        return act.DENY
    end
    local chain = format_chain(txn, der)
    if not chain then
        return act.DENY
    end
    txn.http:req_set_header("Client-Cert-Chain", chain)
end)
