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

local Enforcer = require("src.main.Enforcer")
local MatcherIndex = require("src.main.MatcherIndex")
local Model = require("src.model.Model")
local DefaultRoleManager = require("src.rbac.DefaultRoleManager")
local BuiltInFunctions = require("src.util.BuiltInFunctions")

local unpack = table.unpack or unpack

local requestDefinition = [[
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act, eft

[role_definition]
g = _, _
g2 = _, _
]]

local domainModel = [[
[request_definition]
r = sub, dom, obj, act

[policy_definition]
p = sub, dom, obj, act, eft

[role_definition]
g = _, _, _

[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))

[matchers]
m = g(r.sub, p.sub, r.dom) && r.dom == p.dom && r.obj == p.obj && r.act == p.act
]]

local priorityModel = [[
[request_definition]
r = sub, obj, act

[policy_definition]
p = priority, sub, obj, act, eft

[role_definition]
g = _, _

[policy_effect]
e = priority(p.eft) || deny

[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
]]

local cases = {
    {name = "rbac", indexed = true, model = requestDefinition .. [[
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act]]},
    {name = "deny", indexed = true, model = requestDefinition .. [[
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act]]},
    {name = "deny-override", indexed = true, model = requestDefinition .. [[
[policy_effect]
e = !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act]]},
    {name = "priority", indexed = true, model = requestDefinition .. [[
[policy_effect]
e = priority(p.eft) || deny
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act]]},
    {name = "priority-token", indexed = true, priority = true, model = priorityModel},
    {name = "subject-priority", indexed = true, subjectPriority = true, model = requestDefinition .. [[
[policy_effect]
e = subjectPriority(p.eft) || deny
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act]]},
    {name = "resource-roles", indexed = true, model = requestDefinition .. [[
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub) && g2(r.obj, p.obj) && r.act == p.act]]},
    {name = "keymatch", indexed = true, model = requestDefinition .. [[
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = (g(r.sub, p.sub) && keyMatch(r.obj, p.obj)) && regexMatch(r.act, p.act)]]},
    {name = "equality", indexed = true, model = requestDefinition .. [[
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = p.sub == r.sub && r.obj == p.obj && r.act == p.act]]},
    {name = "disjunction", indexed = false, model = requestDefinition .. [[
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj || r.sub == "u1"]]},
    {name = "pattern", indexed = true, pattern = true, model = requestDefinition .. [[
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && keyMatch(r.obj, p.obj) && r.act == p.act]]},
    {name = "domains", indexed = true, domains = true, model = domainModel},
    {name = "domain-pattern", indexed = true, domains = true, domainPattern = true, model = domainModel},
}

-- newRandom returns a deterministic generator of integers in [0, n).
local function newRandom(seed)
    local state = seed * 7919 + 1
    return function(n)
        state = (state * 16807) % 2147483647
        return state % n
    end
end

local function newEnforcer(text)
    local m = Model:new()
    m:loadModelFromText(text)
    local e = Enforcer:new(m)
    e:setLogger({enabled = false, info = function() end})
    e:buildRoleLinks()
    return e
end

local function enforceBoth(e, request)
    e.disableMatcherIndex = true
    local want = {pcall(e.enforceEx, e, unpack(request))}
    e.disableMatcherIndex = false
    local got = {pcall(e.enforceEx, e, unpack(request))}
    assert.are.same(want, got)
    return got
end

-- countIndexed counts the enforce calls that evaluated only candidate rules.
local function countIndexed(f)
    local candidates = MatcherIndex.candidates
    local used = 0
    MatcherIndex.candidates = function(...)
        local res = candidates(...)
        if res then
            used = used + 1
        end
        return res
    end
    local ok, err = pcall(f)
    MatcherIndex.candidates = candidates
    if not ok then
        error(err, 0)
    end
    return used
end

local function runSeed(c, seed)
    local e = newEnforcer(c.model)
    if c.pattern then
        e:AddNamedMatchingFunc("g", BuiltInFunctions.keyMatch)
    end
    if c.domainPattern then
        e:AddNamedDomainMatchingFunc("g", BuiltInFunctions.keyMatch)
    end

    local rnd = newRandom(seed)
    local function pick(prefix, n)
        return prefix .. tostring(rnd(n))
    end
    local function subject()
        if c.pattern and rnd(5) == 0 then
            return "r*"
        end
        if rnd(2) == 0 then
            return pick("u", 30)
        end
        return pick("r", 20)
    end
    local effects = {"allow", "allow", "allow", "deny", "unknown"}
    local acts = {"read", "write", "read|write"}
    local function newRule()
        if c.domains then
            return {subject(), pick("d", 3), pick("o", 10), acts[rnd(2) + 1], effects[rnd(#effects) + 1]}
        end
        local obj = pick("o", 10)
        if rnd(4) == 0 then
            obj = "/" .. pick("o", 10) .. "/*"
        end
        local rule = {subject(), obj, acts[rnd(#acts) + 1], effects[rnd(#effects) + 1]}
        if c.priority then
            table.insert(rule, 1, tostring(rnd(9) + 1))
        end
        return rule
    end

    local links = {}
    for _ = 1, c.pattern and 20 or 100 do
        local link = {subject(), pick("r", 20)}
        if rnd(4) ~= 0 and link[1] ~= "r*" then
            link[1] = pick("u", 30)
        end
        if c.domains then
            table.insert(link, pick("d", 3))
            if c.domainPattern and rnd(4) == 0 then
                link[3] = "d*"
            end
        end
        table.insert(links, link)
    end
    e:AddGroupingPolicies(links)
    if e.model.model["g"]["g2"] then
        local objLinks = {}
        for _ = 1, 10 do
            table.insert(objLinks, {pick("o", 10), pick("o", 10)})
        end
        e:AddNamedGroupingPolicies("g2", objLinks)
    end

    -- A pattern makes every hasLink walk all roles, so that case is kept small.
    local rules = {}
    for _ = 1, c.pattern and 30 or 300 do
        table.insert(rules, newRule())
    end
    e:AddPolicies(rules)
    -- Like loadPolicy, sort once the rules are in: Policy:addPolicy misplaces
    -- rules after the priority index is known.
    if c.priority then
        e.model:sortPoliciesByPriority()
    end
    if c.subjectPriority then
        e.model:sortPoliciesBySubjectHierarchy()
    end

    local plan = MatcherIndex.analyze(e.model.model["m"]["m"].value, e.model)
    assert.are.equal(c.indexed, plan ~= nil)

    return countIndexed(function()
        for _ = 1, c.pattern and 20 or 100 do
            local obj = pick("o", 10)
            if rnd(3) == 0 then
                obj = "/" .. pick("o", 10) .. "/x"
            end
            local request = {subject(), obj, acts[rnd(2) + 1]}
            if c.domains then
                request = {subject(), pick("d", 3), pick("o", 10), acts[rnd(2) + 1]}
            end
            if rnd(10) == 0 then
                request[1] = "nobody"
            end
            enforceBoth(e, request)

            if rnd(20) == 0 then
                e:RemoveGroupingPolicy(links[rnd(#links) + 1])
            end
            if rnd(20) == 0 then
                e:RemovePolicy(rules[rnd(#rules) + 1])
            end
            if rnd(20) == 0 then
                local i = rnd(#rules) + 1
                local rule = newRule()
                if e:UpdatePolicy(rules[i], rule) then
                    rules[i] = rule
                end
            end
            if rnd(40) == 0 then
                local rule = newRule()
                e:AddPolicy(rule)
                table.insert(rules, rule)
            end
            if rnd(40) == 0 then
                if c.priority then
                    e.model:sortPoliciesByPriority()
                elseif c.subjectPriority then
                    e.model:sortPoliciesBySubjectHierarchy()
                end
            end
        end
    end)
end

describe("Matcher index tests", function()
    for _, c in ipairs(cases) do
        it("matches the full scan: " .. c.name, function()
            local used = 0
            for seed = 0, c.pattern and 0 or 2 do
                used = used + runSeed(c, seed)
            end
            if c.indexed and not c.pattern then
                assert.is.True(used > 0)
            else
                assert.are.equal(0, used)
            end
        end)
    end

    it("splits the matcher at top-level &&", function()
        local split = MatcherIndex.splitTopLevelConjuncts
        assert.are.same({"g(r_sub, p_sub)", "r_obj == p_obj"}, split("g(r_sub, p_sub) && r_obj == p_obj"))
        assert.are.same({"(a && b)", 'keyMatch(r_obj, "x&&y")'}, split('(a && b) && keyMatch(r_obj, "x&&y")'))
        assert.are.same({"a", '"x||y"'}, split('a && "x||y"'))
        assert.is_nil(split("a && b || c"))
        assert.is_nil(split("a && b or c"))
        assert.is_nil(split("a and b"))
        assert.is_nil(split("a = b && c"))
        assert.are.same({"a <= b", "c ~= d", "e != f"}, split("a <= b && c ~= d && e != f"))
        assert.are.equal("a && (b)", MatcherIndex.trimOuterParentheses("((a && (b)))"))
        assert.are.equal("(a) && (b)", MatcherIndex.trimOuterParentheses("(a) && (b)"))
    end)

    it("uses only the terms before the first other conjunct", function()
        local e = newEnforcer(requestDefinition .. [[
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = keyMatch(r.obj, p.obj) && g(r.sub, p.sub) && r.act == p.act]])
        assert.is_nil(MatcherIndex.analyze(e.model.model["m"]["m"].value, e.model))

        e = newEnforcer(requestDefinition .. [[
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = (r.act == p.act && g(r.sub, p.sub, "d1")) && keyMatch(r.obj, p.obj) && r.obj == p.obj]])
        local terms = MatcherIndex.analyze(e.model.model["m"]["m"].value, e.model)
        assert.are.same({{requestIndex = 3, policyIndex = 3}, {gName = "g", requestIndex = 1, policyIndex = 1, domainLiteral = "d1"}}, terms)
    end)

    it("falls back to the full scan", function()
        local e = newEnforcer(requestDefinition .. [[
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act]])
        for i = 1, 15 do
            e:AddPolicy("u" .. i, "o1", "read", "allow")
        end
        assert.are.equal(0, countIndexed(function()
            assert.are.same({true, true, {"u1", "o1", "read", "allow"}}, enforceBoth(e, {"u1", "o1", "read"}))
        end))

        e:AddPolicy("u16", "o1", "read", "allow")
        assert.are.equal(1, countIndexed(function()
            assert.are.same({true, true, {"u16", "o1", "read", "allow"}}, enforceBoth(e, {"u16", "o1", "read"}))
        end))

        -- A request value that is not a string.
        assert.are.equal(0, countIndexed(function()
            enforceBoth(e, {{name = "u1"}, "o1", "read"})
        end))

        -- A rule with the wrong number of fields.
        e:AddPolicy("u17", "o1", "read")
        assert.are.equal(0, countIndexed(function()
            local res = enforceBoth(e, {"u1", "o1", "read"})
            assert.is.False(res[1])
            assert.is.truthy(string.find(res[2], "invalid policy size", 1, true))
        end))
        e:RemovePolicy("u17", "o1", "read")

        -- A key outside 1..#policy, which the full scan also evaluates.
        local policy = e.model.model["p"]["p"].policy
        policy[0] = {"u1", "o2", "read", "allow"}
        e.model.model["p"]["p"].policyVersion = e.model.model["p"]["p"].policyVersion + 1
        assert.are.equal(0, countIndexed(function()
            enforceBoth(e, {"u1", "o2", "read"})
        end))
        policy[0] = nil

        -- A role manager of another type.
        local rm = e.model.model["g"]["g"].RM
        e.model.model["g"]["g"].RM = setmetatable({}, {__index = rm})
        assert.are.equal(0, countIndexed(function()
            enforceBoth(e, {"u1", "o1", "read"})
        end))
        e.model.model["g"]["g"].RM = rm
    end)

    it("does not use the index with eval", function()
        local e = newEnforcer(requestDefinition .. [[
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && eval(p.act)]])
        for i = 1, 20 do
            e:AddPolicy("u" .. i, "o1", "r_act == 'read'", "allow")
        end
        assert.are.equal(0, countIndexed(function()
            enforceBoth(e, {"u3", "o1", "read"})
        end))
    end)

    it("links roles exactly like hasLink", function()
        local rm = DefaultRoleManager:new(10)
        for i = 1, 15 do
            rm:addLink("n" .. i, "n" .. (i + 1))
        end
        rm:addLink("n3", "n1")
        rm:addLink("x", "n2", "d1")
        local linked = rm:getLinkedRoles("n1")
        local set = {}
        for _, name in ipairs(linked) do
            set[name] = true
        end
        for i = 1, 16 do
            assert.are.equal(rm:hasLink("n1", "n" .. i), set["n" .. i] == true)
        end
        assert.are.equal(12, #linked)

        local count = 0
        for _ in pairs(rm.allRoles) do
            count = count + 1
        end
        assert.are.same({"nobody"}, rm:getLinkedRoles("nobody"))
        assert.are.same({"x", "n2"}, rm:getLinkedRoles("x", "d1"))
        assert.are.same({"x"}, rm:getLinkedRoles("x", "d2"))
        local after = 0
        for _ in pairs(rm.allRoles) do
            after = after + 1
        end
        assert.are.equal(count, after)

        rm:addLink("a::b", "c")
        rm:addLink("b", "e", "a")
        assert.are.same({"a::b", "c"}, rm:getLinkedRoles("a::b"))
        assert.are.same({"b", "e"}, rm:getLinkedRoles("b", "a"))
        rm:addLink(1, "c")
        assert.is_nil(rm:getLinkedRoles("n1"))
        rm:clear()
        assert.are.same({"n1"}, rm:getLinkedRoles("n1"))
        rm.matchingFunc = BuiltInFunctions.keyMatch
        assert.is_nil(rm:getLinkedRoles("n1"))

        rm = DefaultRoleManager:new(2, nil, BuiltInFunctions.keyMatch)
        rm:addLink("a", "b", "*")
        rm:addLink("b", "c", "d1")
        rm:addLink("c", "d", "d2")
        rm:addLink("c", "e", "*")
        rm:addLink("e", "f", "d1")
        for _, domain in ipairs({"d1", "d2", "*"}) do
            local names = {}
            for _, n in ipairs(rm:getLinkedRoles("a", domain)) do
                names[n] = true
            end
            for _, n in ipairs({"a", "b", "c", "d", "e", "f"}) do
                assert.are.equal(rm:hasLink("a", n, domain), names[n] == true)
            end
        end
    end)
end)
