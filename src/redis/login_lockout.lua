-- Serialize lock reads, failure transitions and success clears on the
-- existing two keys. Never convert a persisted i64 counter to a Lua number
-- until its magnitude is known to fit in u32.
local function greater(a, b)
    if #a ~= #b then return #a > #b end
    return a > b
end
local max_i64 = '9223372036854775807'
local function valid_integer(value)
    return (value == '0' or string.match(value, '^[1-9]%d*$'))
        and not greater(value, max_i64)
end

local operation = ARGV[1]
local now = ARGV[2]
local lock = redis.call('GET', KEYS[1])
if lock then
    if not valid_integer(lock) or lock == '0' then
        return redis.error_reply('invalid login lock marker')
    end
    if greater(lock, now) then
        -- A concurrent failure can lock the account after a successful
        -- credential check started. A success must never erase that lock.
        return 1
    end
end

if operation == 'check' then
    -- Do not delete a stale marker from a separate read/modify/write sequence.
    return 0
elseif operation == 'clear' then
    redis.call('DEL', KEYS[1], KEYS[2])
    return 0
elseif operation ~= 'record' then
    return redis.error_reply('invalid login lock operation')
end

local count = redis.call('GET', KEYS[2]) or '0'
if not valid_integer(count) or count == max_i64 then
    return redis.error_reply('invalid or overflowing login failure counter')
end
local threshold = ARGV[3]
local ttl = ARGV[4]
local expires = ARGV[5]
-- Compare the exact decimal magnitude first. The remaining arithmetic
-- below is bounded by the configured u32 threshold and is exact in Lua.
if not greater(threshold, count) or tonumber(count) + 1 >= tonumber(threshold) then
    -- Publish the lock before clearing the old counter. Redis scripts do
    -- not roll back earlier writes on later command errors. If DEL fails,
    -- the caller rejects authentication and the active lock is retained.
    redis.call('SET', KEYS[1], expires, 'EX', ttl)
    redis.call('DEL', KEYS[2])
else
    -- SET EX is one operation: a successful counter write always has a TTL.
    redis.call('SET', KEYS[2], string.format('%.0f', tonumber(count) + 1), 'EX', ttl)
end
return 0
