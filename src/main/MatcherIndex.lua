-- Licensed to the Apache Software Foundation (ASF) under one
-- or more contributor license agreements.  See the NOTICE file
-- distributed with this work for additional information
-- regarding copyright ownership.  The ASF licenses this file
-- to you under the Apache License, Version 2.0 (the
-- "License"); you may not use this file except in compliance
-- with the License.  You may obtain a copy of the License at
--
--   https://www.apache.org/licenses/LICENSE-2.0
--
-- Unless required by applicable law or agreed to in writing,
-- software distributed under the License is distributed on an
-- "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
-- KIND, either express or implied.  See the License for the
-- specific language governing permissions and limitations
-- under the License.

local DefaultRoleManager = require("src.rbac.DefaultRoleManager")

--[[
    * MatcherIndex finds the rules that the matcher can match for a request.
    * A term is a top-level conjunct of the matcher that can only be true for
    * rules whose policy field holds one of a known set of names:
    * g(r_x, p_y[, domain]) holds only for p_y in the roles linked to r_x, and
    * r_x == p_y only for p_y equal to r_x.
]]
local MatcherIndex = {
    -- the smallest policy that is filtered through the index; scanning fewer
    -- rules costs less than finding the candidates.
    minPolicySize = 16
}

local function indexOf(tokens, token)
    for i, t in ipairs(tokens) do
        if t == token then
            return i
        end
    end
end

-- literalEnd returns the index of the quote that closes the string literal opening at s[i].
local function literalEnd(s, i)
    local quote = string.sub(s, i, i)
    local j = i + 1
    while j <= #s do
        local c = string.sub(s, j, j)
        if c == quote then
            return j
        end
        if c == "\\" then
            j = j + 1
        end
        j = j + 1
    end
end

local function isWord(s, i, word)
    if string.sub(s, i, i + #word - 1) ~= word then
        return false
    end
    return not string.find(string.sub(s, i - 1, i - 1), "[%w_%.]") and not string.find(string.sub(s, i + #word, i + #word), "[%w_]")
end

--[[
    * splitTopLevelConjuncts splits s at the && operators outside brackets and
    * string literals. It returns nil when an operator with a lower precedence
    * than && appears at the top level.
]]
function MatcherIndex.splitTopLevelConjuncts(s)
    local conjuncts = {}
    local depth = 0
    local start = 1
    local i = 1
    while i <= #s do
        local c = string.sub(s, i, i)
        if c == '"' or c == "'" then
            i = literalEnd(s, i)
            if not i then
                return nil
            end
        elseif c == "(" or c == "[" or c == "{" then
            depth = depth + 1
        elseif c == ")" or c == "]" or c == "}" then
            depth = depth - 1
            if depth < 0 then
                return nil
            end
        elseif depth == 0 then
            local two = string.sub(s, i, i + 1)
            if two == "&&" then
                table.insert(conjuncts, (string.gsub(string.sub(s, start, i - 1), "^%s*(.-)%s*$", "%1")))
                i = i + 1
                start = i + 1
            elseif two == "||" or c == "?" or c == ":" or c == "," or isWord(s, i, "or") or isWord(s, i, "and") then
                return nil
            elseif c == "=" and not string.find(string.sub(s, i - 1, i - 1), "[=!<>~]") and string.sub(s, i + 1, i + 1) ~= "=" then
                return nil
            end
        end
        i = i + 1
    end
    if depth ~= 0 then
        return nil
    end
    table.insert(conjuncts, (string.gsub(string.sub(s, start), "^%s*(.-)%s*$", "%1")))
    return conjuncts
end

-- trimOuterParentheses removes parentheses that enclose the whole expression.
function MatcherIndex.trimOuterParentheses(s)
    while #s >= 2 and string.sub(s, 1, 1) == "(" and string.sub(s, -1) == ")" do
        local depth = 0
        local i = 1
        while i < #s do
            local c = string.sub(s, i, i)
            if c == '"' or c == "'" then
                i = literalEnd(s, i)
                if not i then
                    return s
                end
            elseif c == "(" then
                depth = depth + 1
            elseif c == ")" then
                depth = depth - 1
            end
            if depth == 0 then
                return s
            end
            i = i + 1
        end
        s = string.gsub(string.sub(s, 2, -2), "^%s*(.-)%s*$", "%1")
    end
    return s
end

-- flattenConjuncts returns the conjuncts in the order the matcher evaluates them.
local function flattenConjuncts(s, res)
    local conjuncts = MatcherIndex.splitTopLevelConjuncts(s)
    if not conjuncts then
        return nil
    end
    for _, conjunct in ipairs(conjuncts) do
        local inner = MatcherIndex.trimOuterParentheses(conjunct)
        if inner == conjunct or not flattenConjuncts(inner, res) then
            table.insert(res, inner)
        end
    end
    return res
end

local function newTerm(gName, requestToken, policyToken, rTokens, pTokens)
    local requestIndex = indexOf(rTokens, requestToken)
    local policyIndex = indexOf(pTokens, policyToken)
    if requestIndex and policyIndex then
        return {gName = gName, requestIndex = requestIndex, policyIndex = policyIndex}
    end
end

local function parseTerm(conjunct, rTokens, pTokens, gSection)
    local gName, args = string.match(conjunct, "^([%a_][%w_]*)%s*(%b())$")
    if gName then
        local requestToken, policyToken, domain = string.match(args, "^%(%s*([%w_]+)%s*,%s*([%w_]+)%s*%)$")
        if not requestToken then
            requestToken, policyToken, domain = string.match(args, "^%(%s*([%w_]+)%s*,%s*([%w_]+)%s*,%s*(.-)%s*%)$")
            if not domain or not (string.find(domain, '^"[^"\\]*"$') or string.find(domain, "^'[^'\\]*'$") or string.find(domain, "^[%w_]+$")) then
                return nil
            end
        end
        if not gSection or not gSection[gName] then
            return nil
        end
        local term = newTerm(gName, requestToken, policyToken, rTokens, pTokens)
        if not term or not domain then
            return term
        end
        local quote = string.sub(domain, 1, 1)
        if quote == '"' or quote == "'" then
            term.domainLiteral = string.sub(domain, 2, -2)
            return term
        end
        term.domainIndex = indexOf(rTokens, domain)
        if term.domainIndex then
            return term
        end
        return nil
    end

    local left, right = string.match(conjunct, "^([%w_]+)%s*==%s*([%w_]+)$")
    if left then
        return newTerm(nil, left, right, rTokens, pTokens) or newTerm(nil, right, left, rTokens, pTokens)
    end
end

--[[
    * analyze returns the terms of the matcher, in the order the matcher
    * evaluates them. Only the conjuncts before the first one that is not a term
    * are returned, so that skipping a rule never skips an evaluation that could
    * raise an error or return something other than false.
]]
function MatcherIndex.analyze(expString, model)
    local rTokens = model.model["r"]["r"].tokens
    local pTokens = model.model["p"]["p"].tokens
    local conjuncts = flattenConjuncts(expString, {})
    if not conjuncts then
        return nil
    end

    local terms = {}
    for _, conjunct in ipairs(conjuncts) do
        local term = parseTerm(conjunct, rTokens, pTokens, model.model["g"])
        if not term then
            break
        end
        table.insert(terms, term)
    end
    if #terms > 0 then
        return terms
    end
end

-- valueIndex maps the values of one policy field to the positions of the rules that hold them.
local function valueIndex(cache, ast, field)
    local idx = cache.values[field]
    local policy = ast.policy
    local version = ast.policyVersion or 0
    if idx and idx.policy == policy and idx.version == version and idx.length == #policy then
        return idx
    end

    idx = {policy = policy, version = version, length = #policy, valid = true, buckets = {}}
    local size = #ast.tokens
    for i, rule in ipairs(policy) do
        local value = rule[field]
        if #rule ~= size or type(value) ~= "string" then
            idx.valid = false
            idx.buckets = nil
            break
        end
        local bucket = idx.buckets[value]
        if bucket then
            table.insert(bucket, i)
        else
            idx.buckets[value] = {i}
        end
    end
    -- The full scan also evaluates the keys outside 1..#policy, such as policy[0].
    local count = 0
    for _ in pairs(policy) do
        count = count + 1
    end
    if count ~= #policy then
        idx.valid = false
        idx.buckets = nil
    end
    cache.values[field] = idx
    return idx
end

local function linkedNames(model, term, name, rvals)
    if not term.gName then
        return {name}
    end

    local domain = term.domainLiteral
    if term.domainIndex then
        domain = rvals[term.domainIndex]
        if type(domain) ~= "string" then
            return nil
        end
    end

    local rm = model.model["g"][term.gName].RM
    if type(rm) ~= "table" or getmetatable(rm) ~= DefaultRoleManager or rm.hasLink ~= DefaultRoleManager.hasLink then
        return nil
    end
    if rm.domainMatchingFunc then
        -- An error from the matching function is left to the full scan to report.
        local ok, names = pcall(rm.getLinkedRoles, rm, name, domain)
        return ok and names or nil
    end
    return rm:getLinkedRoles(name, domain)
end

--[[
    * candidates returns, in policy order, the positions of the rules that the
    * matcher can match for the request. It returns nil when every rule has to
    * be evaluated.
]]
function MatcherIndex.candidates(e, expString, rvals)
    local model = e.model
    local cache = e.matcherIndexCache
    if not cache or cache.model ~= model or cache.modCount ~= model.modCount then
        cache = {model = model, modCount = model.modCount, plans = {}, values = {}}
        e.matcherIndexCache = cache
    end

    local terms = cache.plans[expString]
    if terms == nil then
        terms = MatcherIndex.analyze(expString, model) or false
        cache.plans[expString] = terms
    end
    if not terms then
        return nil
    end

    local ast = model.model["p"]["p"]
    local best, bestNames, bestCount
    for _, term in ipairs(terms) do
        -- A term that cannot be checked here may fail on the rules outside its
        -- candidates, so the terms after it are not used either.
        local name = rvals[term.requestIndex]
        if type(name) ~= "string" then
            break
        end
        local names = linkedNames(model, term, name, rvals)
        if not names then
            break
        end

        local idx = valueIndex(cache, ast, term.policyIndex)
        if not idx.valid then
            return nil
        end
        local count = 0
        for _, n in ipairs(names) do
            local bucket = idx.buckets[n]
            if bucket then
                count = count + #bucket
            end
        end
        if not best or count < bestCount then
            best, bestNames, bestCount = idx, names, count
        end
        if count == 0 then
            break
        end
    end

    if not best then
        return nil
    end
    local res
    local merged = false
    for _, n in ipairs(bestNames) do
        local bucket = best.buckets[n]
        if bucket then
            if not res then
                res = bucket
            else
                if not merged then
                    local copy = {}
                    for i, v in ipairs(res) do
                        copy[i] = v
                    end
                    res = copy
                    merged = true
                end
                for _, v in ipairs(bucket) do
                    table.insert(res, v)
                end
            end
        end
    end
    if merged then
        table.sort(res)
    end
    return res or {}
end

return MatcherIndex
