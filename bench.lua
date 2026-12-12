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
local socket = require("socket")
local Enforcer = require("src.main.Enforcer")
local path = os.getenv("PWD") or io.popen("cd"):read()

-- measure calls f until it has run for at least 1 second, like testing.B in Go.
local function measure(f)
    local n = 1
    while true do
        local x = socket.gettime()*1000
        for i = 1, n do
            f(i)
        end
        x = socket.gettime()*1000 - x
        if x >= 1000 or n >= 100000000 then
            return x, n
        end
        if x < 1 then
            n = n * 100
        else
            n = math.max(n + 1, math.min(n * 100, math.floor(n * 1200 / x)))
        end
    end
end

local function rawEnforce(sub, obj, act)
    local policy = {{"alice", "data1", "read"}, {"bob", "data2", "write"}}
    for _, rule in pairs(policy) do
        if rule[1] == sub and rule[2] == obj and rule[3] == act then
            return true
        end
    end
    return false
end

local function benchmarkRaw()
    return measure(function()
        rawEnforce("alice", "data1", "read")
    end)
end

local function benchmarkBasicModel()
    local e = Enforcer:new(path .. "/examples/basic_model.conf", path .. "/examples/basic_policy.csv")
    e:enableLog(false)
    return measure(function()
        _ = e:enforce("alice", "data1", "read")
    end)
end

local function benchmarkRBACModel()
    local e = Enforcer:new(path .. "/examples/rbac_model.conf", path .. "/examples/rbac_policy.csv")
    e:enableLog(false)
    return measure(function()
        _ = e:enforce("alice", "data2", "read")
    end)
end

local function benchmarkRBACModelSizes(roles, resources, users)
    local e = Enforcer:new(path .. "/examples/rbac_model.conf", path .. "/examples/empty_policy.csv")
    e:enableLog(false)

    local pPolicies = {}
    for i = 0, roles - 1 do
        table.insert(pPolicies, {"group-has-a-very-long-name-"..tostring(i), "data-has-a-very-long-name-"..tostring(i % resources), "read"})
    end
    e:AddPolicies(pPolicies)

    local gPolicies = {}
    for i = 0, users - 1 do
        table.insert(gPolicies, {"user-has-a-very-long-name-"..tostring(i), "group-has-a-very-long-name-"..tostring(i % roles)})
    end
    e:AddGroupingPolicies(gPolicies)

    -- Alternate between things a user can access and things they cannot.
    local enforcements = {}
    for i = 0, 16 do
        local userNum = math.floor(users / 17) * i
        local roleNum = userNum % roles
        local resourceNum = roleNum % resources
        if i % 2 == 0 then
            resourceNum = (resourceNum + 1) % resources
        end
        table.insert(enforcements, {"user-has-a-very-long-name-"..tostring(userNum), "data-has-a-very-long-name-"..tostring(resourceNum), "read"})
    end

    return measure(function(i)
        local r = enforcements[(i - 1) % #enforcements + 1]
        _ = e:enforce(r[1], r[2], r[3])
    end)
end

local function benchmarkRBACModelSizesSmall()
    return benchmarkRBACModelSizes(100, 10, 1000)
end

local function benchmarkRBACModelSizesMedium()
    return benchmarkRBACModelSizes(1000, 100, 10000)
end

local function benchmarkRBACModelSizesLarge()
    return benchmarkRBACModelSizes(10000, 1000, 100000)
end

local function benchmarkRBACModelScale(roles, users, sub, obj)
    local e = Enforcer:new(path .. "/examples/rbac_model.conf", path .. "/examples/empty_policy.csv")
    e:enableLog(false)

    local pPolicies = {}
    for i = 0, roles - 1 do
        table.insert(pPolicies, {"group"..tostring(i), "data"..tostring(math.floor(i / 10)), "read"})
    end
    e:AddPolicies(pPolicies)

    local gPolicies = {}
    for i = 0, users - 1 do
        table.insert(gPolicies, {"user"..tostring(i), "group"..tostring(math.floor(i / 10))})
    end
    e:AddGroupingPolicies(gPolicies)

    return measure(function()
        _ = e:enforce(sub, obj, "read")
    end)
end

local function benchmarkRBACModelSmall()
    -- 100 roles, 10 resources, 1000 users.
    return benchmarkRBACModelScale(100, 1000, "user501", "data9")
end

local function benchmarkRBACModelMedium()
    -- 1000 roles, 100 resources, 10000 users.
    return benchmarkRBACModelScale(1000, 10000, "user5001", "data99")
end

local function benchmarkRBACModelLarge()
    -- 10000 roles, 1000 resources, 100000 users.
    return benchmarkRBACModelScale(10000, 100000, "user50001", "data999")
end

local function benchmarkRBACModelWithResourceRoles()
    local e = Enforcer:new(path .. "/examples/rbac_with_resource_roles_model.conf", path .. "/examples/rbac_with_resource_roles_policy.csv")
    e:enableLog(false)
    return measure(function()
        _ = e:enforce("alice", "data1", "read")
    end)
end

local function benchmarkRBACModelWithDomains()
    local e = Enforcer:new(path .. "/examples/rbac_with_domains_model.conf", path .. "/examples/rbac_with_domains_policy.csv")
    e:enableLog(false)
    return measure(function()
        _ = e:enforce("alice", "domain1", "data1", "read")
    end)
end

local function benchmarkABACModel()
    local e = Enforcer:new(path .. "/examples/abac_model.conf", path .. "/examples/empty_policy.csv")
    e:enableLog(false)

    local data1 = {["Name"] = "data1", ["Owner"] = "alice"}

    return measure(function()
        _ = e:enforce("alice", data1, "read")
    end)
end

local function benchmarkABACRuleModel()
    local e = Enforcer:new(path .. "/examples/abac_rule_model.conf", path .. "/examples/empty_policy.csv")
    e:enableLog(false)

    local sub = {["Name"] = "alice", ["Age"] = 18}
    local policies = {}
    for i = 0, 999 do
        table.insert(policies, {"r.sub.Age > 20", "data"..tostring(i), "read"})
    end
    e:AddPolicies(policies)

    return measure(function()
        _ = e:enforce(sub, "data100", "read")
    end)
end

local function benchmarkKeyMatchModel()
    local e = Enforcer:new(path .. "/examples/keymatch_model.conf", path .. "/examples/keymatch_policy.csv")
    e:enableLog(false)
    return measure(function()
        _ = e:enforce("alice", "/alice_data/resource1", "GET")
    end)
end

local function benchmarkRBACModelWithDeny()
    local e = Enforcer:new(path .. "/examples/rbac_with_deny_model.conf", path .. "/examples/rbac_with_deny_policy.csv")
    e:enableLog(false)
    return measure(function()
        _ = e:enforce("alice", "data1", "read")
    end)
end

local function benchmarkPriorityModel()
    local e = Enforcer:new(path .. "/examples/priority_model.conf", path .. "/examples/priority_policy.csv")
    e:enableLog(false)
    return measure(function()
        _ = e:enforce("alice", "data1", "read")
    end)
end

local function runBenchmark()
    local benchmarks = {
        {"Raw", benchmarkRaw},
        {"Basic Model", benchmarkBasicModel},
        {"RBAC Model", benchmarkRBACModel},
        {"RBAC Model Sizes small", benchmarkRBACModelSizesSmall},
        {"RBAC Model Sizes medium", benchmarkRBACModelSizesMedium},
        {"RBAC Model Sizes large", benchmarkRBACModelSizesLarge},
        {"RBAC Model Small", benchmarkRBACModelSmall},
        {"RBAC Model Medium", benchmarkRBACModelMedium},
        {"RBAC Model Large", benchmarkRBACModelLarge},
        {"RBAC Model with Resources", benchmarkRBACModelWithResourceRoles},
        {"RBAC Model with Domains", benchmarkRBACModelWithDomains},
        {"ABAC Model", benchmarkABACModel},
        {"ABAC Rule Model", benchmarkABACRuleModel},
        {"KeyMatch Model", benchmarkKeyMatchModel},
        {"RBAC Model with Deny", benchmarkRBACModelWithDeny},
        {"Priority Model", benchmarkPriorityModel},
    }

    local filter = os.getenv("BENCH")
    print("Benchmark:")
    for _, b in ipairs(benchmarks) do
        if not filter or string.find(b[1], filter, 1, true) then
            local t, o = b[2]()
            print(b[1] .. ":", "\tTotal ops = " .. tostring(o), "\tTime per op = " .. string.format("%.4f ms", t/o))
        end
    end
end

runBenchmark()