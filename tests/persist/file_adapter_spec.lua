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

local FileAdapter = require("src.persist.file_adapter.FileAdapter")
local Model = require("src.model.Model")

local path = os.getenv("PWD") or io.popen("cd"):read()
local basic_path  = path .. "/examples/basic_model.conf"
local basic_policy_path = path .. "/examples/basic_policy.csv"
local rbac_path = path .. "/examples/rbac_model.conf"
local rbac_policy_path = path .. "/examples/rbac_policy.csv"

local save_policy_path = path .. "/tests/persist/saved_policy.csv"

describe("FileAdapter tests", function() 
    
    it("test initialize", function ()
        local f = FileAdapter:new(basic_policy_path)
        assert.are.same(basic_policy_path, f.filePath)
    end)

    it("test loadPolicy: basic_policy", function ()
        local f = FileAdapter:new(basic_policy_path)
        local m = Model:new()
        m:loadModel(basic_path)
        f:loadPolicy(m)

        local rule = {{"alice", "data1", "read"},
                      {"bob", "data2", "write"}}

        assert.is.True(m:hasPolicy("p", "p", rule[1]))
        assert.are.same(rule, m:getPolicy("p","p"))
    end)

    it("test loadPolicy: rbac_policy", function ()
        local f = FileAdapter:new(rbac_policy_path)
        local m = Model:new()
        m:loadModel(rbac_path)
        f:loadPolicy(m)

        local rule = {"alice", "data1", "read"}
        local g_rule = {"alice", "data2_admin"}

        assert.is.True(m:hasPolicy("p", "p", rule))
        assert.is.True(m:hasPolicy("g", "g", g_rule))
    end)

    it("test savePolicy", function ()
        local f = FileAdapter:new(rbac_policy_path)
        local m = Model:new()
        m:loadModel(rbac_path)
        f:loadPolicy(m)
        f:savePolicy(m, save_policy_path)

        local saved = assert(io.open(save_policy_path, "rb"))
        local text = saved:read("*a")
        saved:close()
        assert.is.Nil(text:find("\r", 1, true))

        local new_file_adapter = FileAdapter:new(save_policy_path)
        local new_model = Model:new()
        new_model:loadModel(rbac_path)
        new_file_adapter:loadPolicy(new_model)

        assert.are.same(new_model:getPolicy("p", "p"),m:getPolicy("p", "p"))
        assert.are.same(new_model:getPolicy("g", "g"),m:getPolicy("g", "g"))
    end)

    it("test not implemented functions", function ()
        local f = FileAdapter:new(basic_policy_path)
        local m = Model:new()
        m:loadModel(basic_path)
        f:loadPolicy(m)

        assert.has_error(function () f:addPolicy() end, "not implemented")
        assert.has_error(function () f:removePolicy() end, "not implemented")
        assert.has_error(function () f:removeFilteredPolicy() end, "not implemented")
    end)

    it("test loadPolicyLine with a missing policy type", function ()
        local Adapter = require("src.persist.Adapter")
        local m = Model:new()
        m:loadModel(basic_path)

        assert.has_error(function () Adapter.loadPolicyLine(", alice, data1, read", m) end, "invalid policy rule: missing policy type")
        assert.are.same({}, m:getPolicy("p", "p"))

        Adapter.loadPolicyLine("p, alice, data1, read", m)
        assert.are.same({{"alice", "data1", "read"}}, m:getPolicy("p", "p"))
    end)

    it("test loadPolicyLine with commas in fields", function ()
        local Adapter = require("src.persist.Adapter")
        local m = Model:new()
        m:loadModel(basic_path)

        Adapter.loadPolicyLine('p, "a,b", data1, read', m)
        assert.are.same({{"a,b", "data1", "read"}}, m:getPolicy("p", "p"))
        assert.is.True(m:hasPolicy("p", "p", {"a,b", "data1", "read"}))
        assert.is.False(m:addPolicy("p", "p", {"a,b", "data1", "read"}))
        assert.is.True(m:removePolicy("p", "p", {"a,b", "data1", "read"}))
        assert.are.same({}, m:getPolicy("p", "p"))
    end)

    it("test savePolicy rejects line breaks in fields", function ()
        local f = FileAdapter:new(rbac_policy_path)
        local m = Model:new()
        m:loadModel(rbac_path)
        f:loadPolicy(m)
        f:savePolicy(m, save_policy_path)

        m:addPolicy("p", "p", {"bob", "data1\np, eve, data2, write", "read"})
        assert.has_error(function () f:savePolicy(m, save_policy_path) end)
        m:removePolicy("p", "p", {"bob", "data1\np, eve, data2, write", "read"})
        m:addPolicy("g", "g", {"bob", "admin\rg, eve, data2_admin"})
        assert.has_error(function () f:savePolicy(m, save_policy_path) end)

        local new_file_adapter = FileAdapter:new(save_policy_path)
        local new_model = Model:new()
        new_model:loadModel(rbac_path)
        new_file_adapter:loadPolicy(new_model)
        assert.is.False(new_model:hasPolicy("p", "p", {"eve", "data2", "write"}))
        assert.is.False(new_model:hasPolicy("g", "g", {"eve", "data2_admin"}))
        assert.are.equal(4, #new_model:getPolicy("p", "p"))
    end)

    it("test savePolicy quotes fields with commas and double quotes", function ()
        local Enforcer = require("src.main.Enforcer")
        local FilteredAdapter = require("src.persist.file_adapter.FilteredAdapter")
        local Filter = require("src.persist.file_adapter.Filter")

        local f = FileAdapter:new(basic_policy_path)
        local m = Model:new()
        m:loadModel(basic_path)
        f:loadPolicy(m)
        m:addPolicy("p", "p", {"alice, data", "data1", "read"})
        m:addPolicy("p", "p", {"bob", 'say "hi", "x"', "write, all"})
        f:savePolicy(m, save_policy_path)

        local new_file_adapter = FileAdapter:new(save_policy_path)
        local new_model = Model:new()
        new_model:loadModel(basic_path)
        new_file_adapter:loadPolicy(new_model)
        assert.are.same(m:getPolicy("p", "p"), new_model:getPolicy("p", "p"))

        local e = Enforcer:new(basic_path, save_policy_path)
        assert.is.True(e:enforce("alice, data", "data1", "read"))
        assert.is.True(e:enforce("bob", 'say "hi", "x"', "write, all"))
        assert.is.False(e:enforce("alice", "data1", "write"))

        local filter = {}
        setmetatable(filter, Filter)
        filter.P = {"", 'say "hi", "x"'}
        filter.G = {}
        local fe = Enforcer:new(basic_path, FilteredAdapter:new(save_policy_path))
        fe:loadFilteredPolicy(filter)
        assert.are.same({{"bob", 'say "hi", "x"', "write, all"}}, fe:GetPolicy())
    end)

    it("test loadPolicy skips the UTF-8 byte order mark", function ()
        local Enforcer = require("src.main.Enforcer")
        local FilteredAdapter = require("src.persist.file_adapter.FilteredAdapter")
        local Filter = require("src.persist.file_adapter.Filter")

        local bom_policy_path = os.tmpname()
        local out = assert(io.open(bom_policy_path, "wb"))
        out:write("\239\187\191p, alice, data1, read\r\ng, bob, alice\r\n")
        out:close()

        local e = Enforcer:new(rbac_path, bom_policy_path)
        assert.is.True(e:enforce("alice", "data1", "read"))
        assert.is.True(e:enforce("bob", "data1", "read"))

        local filter = {}
        setmetatable(filter, Filter)
        filter.P = {"alice"}
        filter.G = {}
        local fe = Enforcer:new(rbac_path, FilteredAdapter:new(bom_policy_path))
        fe:loadFilteredPolicy(filter)
        os.remove(bom_policy_path)
        assert.are.same({{"alice", "data1", "read"}}, fe:GetPolicy())
    end)

    it("test loadPolicy skips duplicate rules", function ()
        local Enforcer = require("src.main.Enforcer")
        local FilteredAdapter = require("src.persist.file_adapter.FilteredAdapter")
        local Filter = require("src.persist.file_adapter.Filter")

        local dup_policy_path = os.tmpname()
        local out = assert(io.open(dup_policy_path, "wb"))
        out:write("p, alice, data1, read\np, bob, data2, write\np, alice, data1, read\ng, bob, alice\ng, bob, alice\n")
        out:close()

        local e = Enforcer:new(rbac_path, dup_policy_path)
        assert.are.same({{"alice", "data1", "read"}, {"bob", "data2", "write"}}, e:GetPolicy())
        assert.are.same({{"bob", "alice"}}, e:GetGroupingPolicy())
        assert.is.True(e:RemovePolicy("alice", "data1", "read"))
        assert.is.False(e:enforce("alice", "data1", "read"))

        local filter = {}
        setmetatable(filter, Filter)
        filter.P = {"alice"}
        filter.G = {}
        local fe = Enforcer:new(rbac_path, FilteredAdapter:new(dup_policy_path))
        fe:loadFilteredPolicy(filter)
        os.remove(dup_policy_path)
        assert.are.same({{"alice", "data1", "read"}}, fe:GetPolicy())
    end)
end)
