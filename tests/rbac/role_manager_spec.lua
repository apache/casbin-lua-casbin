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
local Role = require("src.rbac.Role")
local Util = require("src.util.Util")
local BuiltInFunctions = require("src.util.BuiltInFunctions")

-- test function for testing the matching function functionality in Role Manager
-- true if n1=n2 or n1 matches the pattern of n2 or n2 matches the pattern of n1
-- "?" character needed before any pattern
local function testMatchingFunc(...)
    local args = {...}
    local n1 = args[1]
    local n2 = args[2]
    if n1 == n2 then
        return true
    elseif string.sub(n1, 1, 1) == "?" then
        if string.find(n2, string.sub(n1, 2)) then
            return true
        end
    elseif string.sub(n2, 1, 1) == "?" then
        if string.find(n1, string.sub(n2, 2)) then
            return true
        end
    end
    return false
end

describe("DefaultRoleManager tests", function ()
    it("test role", function ()
        local rm = DefaultRoleManager:new(10)
        rm:addLink("u1", "g1")
        rm:addLink("u2", "g1")
        rm:addLink("u3", "g2")
        rm:addLink("u4", "g2")
        rm:addLink("u4", "g3")
        rm:addLink("g1", "g3")
        --[[
        # Current role inheritance tree:
        #             g3    g2
        #            /  \  /  \
        #          g1    u4    u3
        #         /  \
        #       u1    u2
        ]]
        assert.is.True(rm:hasLink("u1", "g1"))
        assert.is.False(rm:hasLink("u1", "g2"))
        assert.is.True(rm:hasLink("u1", "g3"))
        assert.is.True(rm:hasLink("u2", "g1"))
        assert.is.False(rm:hasLink("u2", "g2"))
        assert.is.True(rm:hasLink("u2", "g3"))
        assert.is.False(rm:hasLink("u3", "g1"))
        assert.is.True(rm:hasLink("u3", "g2"))
        assert.is.False(rm:hasLink("u3", "g3"))
        assert.is.False(rm:hasLink("u4", "g1"))
        assert.is.True(rm:hasLink("u4", "g2"))
        assert.is.True(rm:hasLink("u4", "g3"))

        assert.are.same({"g1"},rm:getRoles("u1"))
        assert.are.same({"g1"},rm:getRoles("u2"))
        assert.are.same({"g2"},rm:getRoles("u3"))
        assert.are.same({"g2", "g3"},rm:getRoles("u4"))
        assert.are.same({"g3"},rm:getRoles("g1"))
        assert.are.same({},rm:getRoles("g2"))
        assert.are.same({},rm:getRoles("g3"))

        assert.are.same({},rm:getUsers("u1"))
        assert.are.same({},rm:getUsers("u2"))
        assert.are.same({},rm:getUsers("u3"))
        assert.are.same({},rm:getUsers("u4"))
        assert.is.True(Util.areTablesSame(rm:getUsers("g1"),{"u2", "u1"}))
        assert.is.True(Util.areTablesSame(rm:getUsers("g2"),{"u3", "u4"}))
        assert.is.True(Util.areTablesSame(rm:getUsers("g3"),{"u4", "g1"}))

        rm:deleteLink("g1", "g3")
        rm:deleteLink("u4", "g2")

        --[[
        # Current role inheritance tree after deleting the links:
        #             g3    g2
        #               \     \
        #          g1    u4    u3
        #         /  \
        #       u1    u2
        ]]

        assert.is.True(rm:hasLink("u1", "g1"))
        assert.is.False(rm:hasLink("u1", "g2"))
        assert.is.False(rm:hasLink("u1", "g3"))
        assert.is.True(rm:hasLink("u2", "g1"))
        assert.is.False(rm:hasLink("u2", "g2"))
        assert.is.False(rm:hasLink("u2", "g3"))
        assert.is.False(rm:hasLink("u3", "g1"))
        assert.is.True(rm:hasLink("u3", "g2"))
        assert.is.False(rm:hasLink("u3", "g3"))
        assert.is.False(rm:hasLink("u4", "g1"))
        assert.is.False(rm:hasLink("u4", "g2"))
        assert.is.True(rm:hasLink("u4", "g3"))

        assert.are.same({"g1"},rm:getRoles("u1"))
        assert.are.same({"g1"},rm:getRoles("u2"))
        assert.are.same({"g2"},rm:getRoles("u3"))
        assert.are.same({"g3"},rm:getRoles("u4"))
        assert.are.same({},rm:getRoles("g1"))
        assert.are.same({},rm:getRoles("g2"))
        assert.are.same({},rm:getRoles("g3"))
    end)

    it("test domain role", function ()
        local rm = DefaultRoleManager:new(10)
        rm:addLink("u1", "g1", "domain1")
        rm:addLink("u2", "g1", "domain1")
        rm:addLink("u3", "admin", "domain2")
        rm:addLink("u4", "admin", "domain2")
        rm:addLink("u4", "admin", "domain1")
        rm:addLink("g1", "admin", "domain1")
        --[[
        # Current role inheritance tree:
        #       domain1:admin    domain2:admin
        #            /       \  /       \
        #      domain1:g1     u4         u3
        #         /  \
        #       u1    u2
        ]]
        assert.is.True(rm:hasLink("u1", "g1", "domain1"))
        assert.is.False(rm:hasLink("u1", "g1", "domain2"))
        assert.is.True(rm:hasLink("u1", "admin", "domain1"))
        assert.is.False(rm:hasLink("u1", "admin", "domain2"))

        assert.is.True(rm:hasLink("u2", "g1", "domain1"))
        assert.is.False(rm:hasLink("u2", "g1", "domain2"))
        assert.is.True(rm:hasLink("u2", "admin", "domain1"))
        assert.is.False(rm:hasLink("u2", "admin", "domain2"))

        assert.is.False(rm:hasLink("u3", "g1", "domain1"))
        assert.is.False(rm:hasLink("u3", "g1", "domain2"))
        assert.is.False(rm:hasLink("u3", "admin", "domain1"))
        assert.is.True(rm:hasLink("u3", "admin", "domain2"))

        assert.is.False(rm:hasLink("u4", "g1", "domain1"))
        assert.is.False(rm:hasLink("u4", "g1", "domain2"))
        assert.is.True(rm:hasLink("u4", "admin", "domain1"))
        assert.is.True(rm:hasLink("u4", "admin", "domain2"))
    end)

    it("test clear", function ()
        local rm = DefaultRoleManager:new(10)
        rm:addLink("u1", "g1")
        rm:addLink("u2", "g1")
        rm:addLink("u3", "g2")
        rm:addLink("u4", "g2")
        rm:addLink("u4", "g3")
        rm:addLink("g1", "g3")
        --[[
        # Current role inheritance tree:
        #             g3    g2
        #            /  \  /  \
        #          g1    u4    u3
        #         /  \
        #       u1    u2
        ]]
        rm:clear()
        
        -- All data is cleared.
        -- No role inheritance now.

        assert.is.False(rm:hasLink("u1", "g1"))
        assert.is.False(rm:hasLink("u1", "g2"))
        assert.is.False(rm:hasLink("u1", "g3"))
        assert.is.False(rm:hasLink("u2", "g1"))
        assert.is.False(rm:hasLink("u2", "g2"))
        assert.is.False(rm:hasLink("u2", "g3"))
        assert.is.False(rm:hasLink("u3", "g1"))
        assert.is.False(rm:hasLink("u3", "g2"))
        assert.is.False(rm:hasLink("u3", "g3"))
        assert.is.False(rm:hasLink("u4", "g1"))
        assert.is.False(rm:hasLink("u4", "g2"))
        assert.is.False(rm:hasLink("u4", "g3"))
    end)

    it("test matchingFunc", function ()
        local rm = DefaultRoleManager:new(10, testMatchingFunc)
        rm:addLink("u1", "g1")
        rm:addLink("u3", "g2")
        rm:addLink("u3", "g3")
        rm:addLink("?^[+-]?u%d+$", "g2")

        assert.is.True(rm:hasLink("u1", "g1"))
        assert.is.True(rm:hasLink("u1", "g2"))
        assert.is.False(rm:hasLink("u1", "g3"))

        assert.is.False(rm:hasLink("u2", "g1"))
        assert.is.True(rm:hasLink("u2", "g2"))
        assert.is.False(rm:hasLink("u2", "g3"))

        assert.is.False(rm:hasLink("u3", "g1"))
        assert.is.True(rm:hasLink("u3", "g2"))
        assert.is.True(rm:hasLink("u3", "g3"))
    end)

    it("test one to many", function ()
        local rm = DefaultRoleManager:new(10, testMatchingFunc)
        rm:addLink("u1", "?^[+-]?g%d+$")
        assert.is.True(rm:hasLink("u1", "g1"))
        assert.is.True(rm:hasLink("u1", "g2"))
        assert.is.False(rm:hasLink("u2", "g1"))
        assert.is.False(rm:hasLink("u2", "g2"))
    end)

    it("test many to one", function ()
        local rm = DefaultRoleManager:new(10, testMatchingFunc)
        rm:addLink("?^[+-]?u%d+$", "g1")
        assert.is.True(rm:hasLink("u1", "g1"))
        assert.is.True(rm:hasLink("u2", "g1"))
        assert.is.False(rm:hasLink("u1", "g2"))
        assert.is.False(rm:hasLink("u2", "g2"))
    end)

    it("test matching function order", function ()
        local rm = DefaultRoleManager:new(10, testMatchingFunc)

        rm:addLink("?^[+-]?g%d+$", "root")
        rm:addLink("u1", "g1")
        assert.is.True(rm:hasLink("u1", "root"))

        rm:clear()

        rm:addLink("u1", "g1")
        rm:addLink("?^[+-]?g%d+$", "root")
        assert.is.True(rm:hasLink("u1", "root"))

        rm:clear()

        rm:addLink("u1", "?^[+-]?g%d+$")
        rm:addLink("g1", "root")
        assert.is.True(rm:hasLink("u1", "root"))

        rm:clear()

        rm:addLink("g1", "root")
        rm:addLink("u1", "?^[+-]?g%d+$")
        assert.is.True(rm:hasLink("u1", "root"))
    end)

    it("test hasLink on a dense cyclic graph", function ()
        local rm = DefaultRoleManager:new(10)
        for i = 1, 20 do
            for j = 1, 20 do
                if i ~= j then
                    rm:addLink("n" .. i, "n" .. j)
                end
            end
        end
        rm:addLink("t", "u")
        assert.is.False(rm:hasLink("n1", "t"))
        assert.is.True(rm:hasLink("n1", "n20"))
    end)

    it("test hasLink hierarchy level", function ()
        local rm = DefaultRoleManager:new(2)
        rm:addLink("a", "b")
        rm:addLink("b", "c")
        rm:addLink("c", "d")
        rm:addLink("d", "e")
        rm:addLink("a", "c")
        assert.is.True(rm:hasLink("a", "d"))
        assert.is.True(rm:hasLink("a", "e"))
        assert.is.True(rm:hasLink("b", "e"))
        assert.is.False(rm:hasLink("b", "f"))

        rm = DefaultRoleManager:new(1)
        rm:addLink("a", "b")
        rm:addLink("b", "c")
        rm:addLink("c", "d")
        assert.is.True(rm:hasLink("a", "c"))
        assert.is.False(rm:hasLink("a", "d"))
    end)

    it("test deleteRole removes every matching role", function ()
        local role = Role:new("u1")
        table.insert(role.roles, Role:new("g1"))
        table.insert(role.roles, Role:new("g1"))
        table.insert(role.roles, Role:new("g2"))
        table.insert(role.roles, Role:new("g1", "domain1"))
        role:deleteRole(Role:new("g1"))
        assert.are.same({"g2", "g1"}, role:getRoles())
        assert.are.equal("domain1", role.roles[2].domain)
    end)

    it("test role names and domains holding ::", function ()
        local rm = DefaultRoleManager:new(10)
        rm:addLink("b", "x", "a")
        rm:addLink("a::b", "y")
        rm:addLink("c", "z", "a::b")
        rm:addLink("b::c", "w", "a")
        assert.is.True(rm:hasLink("b", "x", "a"))
        assert.is.False(rm:hasLink("b", "y", "a"))
        assert.is.True(rm:hasLink("a::b", "y"))
        assert.is.False(rm:hasLink("a::b", "x"))
        assert.is.True(rm:hasLink("c", "z", "a::b"))
        assert.is.False(rm:hasLink("c", "w", "a::b"))
        assert.is.True(rm:hasLink("b::c", "w", "a"))
        assert.is.False(rm:hasLink("b::c", "z", "a"))
        assert.are.same({"y"}, rm:getRoles("a::b"))
        assert.are.same({"x"}, rm:getRoles("b", "a"))
    end)

    it("test toString", function ()
        local rm = DefaultRoleManager:new(10)
        rm:addLink("u1", "g1")
        rm:addLink("u2", "g1")
        rm:addLink("u3", "g2")
        rm:addLink("u4", "g2")
        rm:addLink("u4", "g3")
        rm:addLink("g1", "g3")
        --[[
        # Current role inheritance tree:
        #             g3    g2
        #            /  \  /  \
        #          g1    u4    u3
        #         /  \
        #       u1    u2
        ]]

        assert.are.same("u1 < g1", rm:createRole("u1"):toString())
        assert.are.same("g1 < g3", rm:createRole("g1"):toString())
        assert.are.same("u4 < g2, g3", rm:createRole("u4"):toString())
    end)

    it("test printRoles", function ()
        local rm = DefaultRoleManager:new(10)
        rm:addLink("u1", "g1")
        rm:addLink("u2", "g1")
        rm:addLink("u3", "g2")
        rm:addLink("u4", "g2")
        rm:addLink("u4", "g3")
        rm:addLink("g1", "g3")
        --[[
        # Current role inheritance tree:
        #             g3    g2
        #            /  \  /  \
        #          g1    u4    u3
        #         /  \
        #       u1    u2
        ]]

        assert.has_no.errors(function ()
            rm:printRoles()
        end)
    end)

    it("test domain pattern", function ()
        local rm = DefaultRoleManager:new(10)
        rm:addDomainMatchingFunc(BuiltInFunctions.keyMatch2)

        rm:addLink("u1", "g1", "domain1")
        rm:addLink("u2", "g1", "domain2")
        rm:addLink("u3", "g1", "*")
        rm:addLink("u4", "g2", "domain3")

        -- Current role inheritance tree after deleting the links:
        --       domain1:g1    domain2:g1			domain3:g2
        --		   /      \    /      \					|
        --	 domain1:u1    *:g1     domain2:u2		domain3:u4
        -- 					|
        -- 				   *:u3

        assert.is.True(rm:hasLink("u1", "g1", "domain1"))
        assert.is.False(rm:hasLink("u2", "g1", "domain1"))
        assert.is.True(rm:hasLink("u2", "g1", "domain2"))
        assert.is.True(rm:hasLink("u3", "g1", "domain1"))
        assert.is.True(rm:hasLink("u3", "g1", "domain2"))
        assert.is.False(rm:hasLink("u1", "g2", "domain1"))
        assert.is.True(rm:hasLink("u4", "g2", "domain3"))
        assert.is.False(rm:hasLink("u3", "g2", "domain3"))
    end)

    it("test domain pattern does not create roles", function ()
        local rm = DefaultRoleManager:new(10)
        rm:addDomainMatchingFunc(BuiltInFunctions.keyMatch2)
        rm:addLink("u1", "g1", "*")
        rm:addLink("u2", "g2", "domain1")

        local function count()
            local n = 0
            for _ in pairs(rm.allRoles) do
                n = n + 1
            end
            return n
        end
        local before = count()
        assert.is.True(rm:hasLink("u1", "g1", "domain2"))
        assert.is.False(rm:hasLink("u1", "g2", "domain2"))
        assert.are.same({}, rm:getRoles("u1", "domain2"))
        assert.are.same({"g1"}, rm:getRoles("u1", "*"))
        assert.are.same({"u1"}, rm:getUsers("g1", "*"))
        assert.are.equal(before, count())
    end)

    it("test all matching functions", function ()
        local rm = DefaultRoleManager:new(10)
        rm:addMatchingFunc(BuiltInFunctions.keyMatch2)
        rm:addDomainMatchingFunc(BuiltInFunctions.keyMatch2)

        -- Current role inheritance tree after deleting the links:
        --  		*:book_group
        --				|
        -- 			*:/book/:id

        rm:addLink("/book/:id", "book_group", "*")
        assert.is.True(rm:hasLink("/book/1", "book_group", "domain1"))
        assert.is.True(rm:hasLink("/book/2", "book_group", "domain1"))
    end)
end)
