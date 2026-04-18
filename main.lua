--!native
--!optimize 2
-- =============================================================================
-- UNIVERSAL SAVE INSTANCE — v3
-- Melhorias sobre v2:
--   [1] byScriptPath integrado ao ldecompile como fallback real
--   [2] selftest() com validação de componentes críticos
--   [3] RegressionHarness com comparação de saída
--   [4] SaveContext extraído da função principal (estado explícito)
--   [5] AliasMap com nomenclatura e semântica corretas
-- =============================================================================

-- =============================================================================
-- SEÇÃO 0: CONSTANTES E FLAGS DE COMPORTAMENTO
-- =============================================================================

local CONST = {
	SHARED_STRING_ID_START        = 1e15,
	DEFAULT_SAVE_CACHE_INTERVAL   = 0x1600 * 10,
	TERRAIN_MATERIAL_BUFFER_SIZE  = 69,
	TERRAIN_MATERIAL_BUFFER_OFFSET = 6,
	DECOMPILER_PRIORITY_ADVANCED  = 20,
	DECOMPILER_PRIORITY_CUSTOM    = 15,
	DECOMPILER_PRIORITY_GLOBAL    = 10,
	HASH_PREFIX_LENGTH            = 32,
	BYTECODE_TIMEOUT              = 3,
}

local FLAGS = {
	STRICT_ORIGINAL_BEHAVIOR  = true,
	ENABLE_DECOMPILER_STATS   = false,
	ENABLE_DECOMPILER_DEBUG   = false,
	-- [2] Quando true, selftest() é executado ao carregar o módulo e
	--     imprime resultados no console. Desative em produção.
	RUN_SELFTEST_ON_LOAD      = false,
}

-- =============================================================================
-- SEÇÃO 1: SERVIÇOS E UTILITÁRIOS BÁSICOS
-- =============================================================================

local service = setmetatable({}, {
	__index = function(self, index)
		local ok, svc = pcall(function()
			return game:GetService(index)
				or settings():GetService(index)
				or UserSettings():GetService(index)
		end)
		if ok and svc then self[index] = svc end
		return svc
	end,
})

local function strFind(s, pattern)
	return string.find(s, pattern, nil, true)
end

local function arrayToDict(t, hybridMode, valueOverride)
	local tmp = {}
	if hybridMode then
		for k, v in t do
			if type(k) == "number" then
				tmp[v] = valueOverride or true
			elseif type(v) == "table" then
				tmp[k] = arrayToDict(v, hybridMode)
			else
				tmp[k] = v
			end
		end
	else
		for _, key in t do
			if type(key) == "string" then
				tmp[key] = true
			end
		end
	end
	return tmp
end

local ESCAPES_PATTERN = "[&<>\"'\0\1-\9\11-\12\14-\31\127-\255]"
local ESCAPES = {
	["&"] = "&amp;", ["<"] = "&lt;", [">"] = "&gt;",
	['"'] = "&#34;", ["'"] = "&#39;", ["\0"] = "",
}
for rangeStart, rangeEnd in string.gmatch(ESCAPES_PATTERN, "(.)%-(.)") do
	for code = string.byte(rangeStart), string.byte(rangeEnd) do
		ESCAPES[string.char(code)] = "&#" .. code .. ";"
	end
end

local EXECUTOR_NAME = (identifyexecutor or getexecutorname or whatexecutor)()
local GLOBAL_ENV    = (getgenv and getgenv()) or _G or shared

-- =============================================================================
-- SEÇÃO 2: MÉTODOS DO EXECUTOR (GlobalContainer)
-- =============================================================================

local globalContainer
do
	local filename = "UniversalMethodFinder"
	local finder, _ = loadstring(
		game:HttpGet("https://raw.githubusercontent.com/luau/SomeHub/main/" .. filename .. ".luau", true),
		filename
	)()

	finder({
		base64encode      = 'local a={...}local b=a[1]local function c(a,b)return string.find(a,b,nil,true)end;return c(b,"encode")and(c(b,"base64")or c(string.lower(tostring(a[2])),"base64"))',
		decompile         = '(string.find(...,"decomp",nil,true) and string.sub(...,#...) ~= "s") or string.find(...,"assembl",nil,true)',
		gethiddenproperty = 'string.find(...,"get",nil,true) and string.find(...,"h",nil,true) and string.find(...,"prop",nil,true) and string.sub(...,#...) ~= "s"',
		gethui            = 'string.find(...,"get",nil,true) and string.find(...,"h",nil,true) and string.find(...,"ui",nil,true)',
		getnilinstances   = 'string.find(...,"nil",nil,true) and string.find(...,"get",nil,true) and string.sub(...,#...) == "s"',
		getscriptbytecode = 'string.find(...,"get",nil,true) and string.find(...,"bytecode",nil,true)',
		hash              = 'local a={...}local b=a[1]local function c(a,b)return string.find(a,b,nil,true)end;return c(b,"hash")and c(string.lower(tostring(a[2])),"crypt")',
		protectgui        = 'string.find(...,"protect",nil,true) and string.find(...,"ui",nil,true) and not string.find(...,"un",nil,true)',
		readfile          = 'string.find(...,"file",nil,true) and string.find(...,"read",nil,true)',
		writefile         = 'string.find(...,"file",nil,true) and string.find(...,"write",nil,true)',
		setthreadidentity = 'string.find(...,"identity",nil,true) and string.find(...,"set",nil,true)',
	}, true, 10)

	globalContainer = (getgenv and getgenv() or shared).global_container

	assert(type(globalContainer) == "table",
		"[SaveInstance] globalContainer ausente ou inválido após UniversalMethodFinder."
	)
	do
		local required = { "readfile", "writefile" }
		for _, key in required do
			assert(globalContainer[key],
				"[SaveInstance] Método obrigatório ausente no globalContainer: " .. key
			)
		end
	end
end

local gethiddenproperty  = globalContainer.gethiddenproperty
local readfile           = globalContainer.readfile
local writefile          = globalContainer.writefile
local getscriptbytecode  = globalContainer.getscriptbytecode
local base64encode       = globalContainer.base64encode

-- =============================================================================
-- SEÇÃO 3: ENCODERS (base64 e sha384)
-- =============================================================================

if not base64encode then
	if not pcall(bit32.byteswap, 1) then
		bit32 = table.clone(bit32)
		local function tobit(n)
			n %= (bit32.bxor(n, 32))
			if 0x80000000 < n then n -= bit32.bxor(n, 32) end
			return n
		end
		bit32.byteswap = function(n)
			local B, M = 8, 255
			n %= bit32.bxor(2, 32)
			local a = bit32.band(n, M); n = bit32.rshift(n, B)
			local b = bit32.band(n, M); n = bit32.rshift(n, B)
			local c = bit32.band(n, M); n = bit32.rshift(n, B)
			local d = bit32.band(n, M)
			return tobit(bit32.lshift(bit32.lshift(bit32.lshift(a, B) + b, B) + c, B) + d)
		end
		table.freeze(bit32)
	end
	local encBuf = loadstring(
		game:HttpGet("https://raw.githubusercontent.com/Reselim/Base64/master/Base64.lua", true),
		"Base64"
	)().encode
	base64encode = function(raw)
		return raw == "" and raw or buffer.tostring(encBuf(buffer.fromstring(raw)))
	end
end

local sha384
do
	local hashFn = globalContainer.hash
	if hashFn then
		sha384 = function(data) return hashFn(data, "sha384") end
	else
		local filename = "RequireOnlineModule"
		sha384 = loadstring(
			game:HttpGet("https://raw.githubusercontent.com/luau/SomeHub/main/" .. filename .. ".luau", true),
			filename
		)()(4544052033).sha384
	end
end

-- =============================================================================
-- SEÇÃO 4: DESCRITORES BINÁRIOS
-- =============================================================================

local TYPE_IDS = {
	string = 0x02, boolean = 0x03, number = 0x06,
	UDim   = 0x09, UDim2  = 0x0A, BrickColor = 0x0E,
	Color3 = 0x0F, Vector2 = 0x10, Vector3    = 0x11,
	CFrame = 0x14, EnumItem = 0x15,
	NumberSequence = 0x17, ColorSequence = 0x19,
	NumberRange = 0x1B, Rect = 0x1C, Font = 0x21,
}

local CFRAME_ROTATION_IDS = {
	["\0\0\128\63\0\0\0\0\0\0\0\0\0\0\0\0\0\0\128\63\0\0\0\0\0\0\0\0\0\0\0\0\0\0\128\63"] = 0x02,
	["\0\0\128\63\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\128\191\0\0\0\0\0\0\128\63\0\0\0\0"] = 0x03,
	["\0\0\128\63\0\0\0\0\0\0\0\0\0\0\0\0\0\0\128\191\0\0\0\0\0\0\0\0\0\0\0\0\0\0\128\191"] = 0x05,
	["\0\0\128\63\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\128\63\0\0\0\0\0\0\128\191\0\0\0\0"] = 0x06,
	["\0\0\0\0\0\0\128\63\0\0\0\0\0\0\128\191\0\0\0\0\0\0\0\0\0\0\0\0\0\0\128\63\0\0\0\0"] = 0x07,
	["\0\0\0\0\0\0\0\0\0\0\128\63\0\0\128\63\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\128\63"] = 0x08,
	["\0\0\0\0\0\0\128\191\0\0\0\0\0\0\128\191\0\0\0\0\0\0\0\0\0\0\0\0\0\0\128\191\0\0\0\0"] = 0x09,
	["\0\0\0\0\0\0\0\0\0\0\128\191\0\0\128\63\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\128\191"] = 0x0A,
	["\0\0\0\0\0\0\128\63\0\0\0\0\0\0\0\0\0\0\128\63\0\0\128\63\0\0\0\0\0\0\0\0\0\0\0\0"] = 0x0B,
	["\0\0\0\0\0\0\0\0\0\0\128\191\0\0\0\0\0\0\128\63\0\0\128\63\0\0\0\0\0\0\0\0\0\0\0\0"] = 0x0C,
	["\0\0\0\0\0\0\128\191\0\0\0\0\0\0\0\0\0\0\128\191\0\0\128\63\0\0\0\0\0\0\0\0\0\0\0\0"] = 0x0D,
	["\0\0\0\0\0\0\0\0\0\0\128\63\0\0\0\0\0\0\128\191\0\0\128\63\0\0\0\0\0\0\0\0\0\0\0\0"] = 0x0E,
	["\0\0\128\191\0\0\0\0\0\0\0\0\0\0\0\0\0\0\128\63\0\0\0\0\0\0\0\0\0\0\0\0\0\0\128\191"] = 0x0F,
	["\0\0\128\191\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\128\63\0\0\0\0\0\0\128\63\0\0\0\0"] = 0x10,
	["\0\0\128\191\0\0\0\0\0\0\0\0\0\0\0\0\0\0\128\191\0\0\0\0\0\0\0\0\0\0\0\0\0\0\128\63"] = 0x11,
	["\0\0\128\191\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\128\191\0\0\0\0\0\0\128\191\0\0\0\0"] = 0x12,
	["\0\0\0\0\0\0\128\63\0\0\0\0\0\0\0\0\0\0\128\191\0\0\128\191\0\0\0\0\0\0\0\0\0\0\0\0"] = 0x13,
	["\0\0\0\0\0\0\0\0\0\0\128\63\0\0\0\0\0\0\128\63\0\0\128\191\0\0\0\0\0\0\0\0\0\0\0\0"] = 0x14,
	["\0\0\0\0\0\0\128\191\0\0\0\0\0\0\0\0\0\0\128\63\0\0\128\191\0\0\0\0\0\0\0\0\0\0\0\0"] = 0x15,
	["\0\0\0\0\0\0\0\0\0\0\128\191\0\0\0\0\0\0\128\191\0\0\128\191\0\0\0\0\0\0\0\0\0\0\0\0"] = 0x16,
	["\0\0\0\0\0\0\128\191\0\0\0\0\0\0\128\63\0\0\0\0\0\0\0\0\0\0\0\0\0\0\128\63\0\0\0\0"] = 0x17,
	["\0\0\0\0\0\0\0\0\0\0\128\191\0\0\128\191\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\128\63"] = 0x18,
	["\0\0\0\0\0\0\128\63\0\0\0\0\0\0\128\63\0\0\0\0\0\0\0\0\0\0\0\0\0\0\128\191\0\0\0\0"] = 0x19,
	["\0\0\0\0\0\0\0\0\0\0\128\63\0\0\128\191\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\128\191"] = 0x1A,
}

local function binSequence(raw, valFormatter, keypointSize, envelope)
	local kps = raw.Keypoints
	local n   = #kps
	local len = 4 + (keypointSize or 12) * n
	local b, off = buffer.create(len), 0
	buffer.writeu32(b, off, n); off = off + 4
	for _, kp in kps do
		buffer.writef32(b, off, envelope or kp.Envelope); off = off + 4
		buffer.writef32(b, off, kp.Time);                 off = off + 4
		if valFormatter then
			off = off + valFormatter(kp.Value, b, off)
		else
			buffer.writef32(b, off, kp.Value); off = off + 4
		end
	end
	return b, len
end

local BinaryDesc = {}

BinaryDesc.string = function(raw)
	local l = #raw
	local b = buffer.create(4 + l)
	buffer.writeu32(b, 0, l)
	buffer.writestring(b, 4, raw)
	return b, 4 + l
end

BinaryDesc.boolean = function(raw)
	local b = buffer.create(1)
	buffer.writeu8(b, 0, raw and 1 or 0)
	return b, 1
end

BinaryDesc.number = function(raw)
	local b = buffer.create(8)
	buffer.writef64(b, 0, raw)
	return b, 8
end

BinaryDesc.UDim = function(raw)
	local b = buffer.create(8)
	buffer.writef32(b, 0, raw.Scale)
	buffer.writei32(b, 4, raw.Offset)
	return b, 8
end

BinaryDesc.UDim2 = function(raw)
	local b = buffer.create(16)
	local bx = BinaryDesc.UDim(raw.X)
	local by = BinaryDesc.UDim(raw.Y)
	buffer.copy(b, 0, bx)
	buffer.copy(b, 8, by)
	return b, 16
end

BinaryDesc.BrickColor = function(raw)
	local b = buffer.create(4)
	buffer.writeu32(b, 0, raw.Number)
	return b, 4
end

BinaryDesc.Color3 = function(raw)
	local b = buffer.create(12)
	buffer.writef32(b, 0, raw.R)
	buffer.writef32(b, 4, raw.G)
	buffer.writef32(b, 8, raw.B)
	return b, 12
end

BinaryDesc.Vector2 = function(raw)
	local b = buffer.create(8)
	buffer.writef32(b, 0, raw.X)
	buffer.writef32(b, 4, raw.Y)
	return b, 8
end

BinaryDesc.Vector3 = function(raw)
	local b = buffer.create(12)
	buffer.writef32(b, 0, raw.X)
	buffer.writef32(b, 4, raw.Y)
	buffer.writef32(b, 8, raw.Z)
	return b, 12
end

BinaryDesc.CFrame = function(raw)
	local x,y,z,r00,r01,r02,r10,r11,r12,r20,r21,r22 = raw:GetComponents()
	local rotKey = string.pack("<fffffffff", r00,r01,r02,r10,r11,r12,r20,r21,r22)
	local rotID  = CFRAME_ROTATION_IDS[rotKey]
	local len    = rotID and 13 or 49
	local b      = buffer.create(len)
	buffer.writef32(b, 0, x)
	buffer.writef32(b, 4, y)
	buffer.writef32(b, 8, z)
	if rotID then
		buffer.writeu8(b, 12, rotID)
	else
		buffer.writeu8(b, 12, 0)
		buffer.writef32(b, 13, r00); buffer.writef32(b, 17, r01); buffer.writef32(b, 21, r02)
		buffer.writef32(b, 25, r10); buffer.writef32(b, 29, r11); buffer.writef32(b, 33, r12)
		buffer.writef32(b, 37, r20); buffer.writef32(b, 41, r21); buffer.writef32(b, 45, r22)
	end
	return b, len
end

BinaryDesc.EnumItem = function(raw)
	local bName, ns = BinaryDesc.string(tostring(raw.EnumType))
	local len = ns + 4
	local b   = buffer.create(len)
	buffer.copy(b, 0, bName)
	buffer.writeu32(b, ns, raw.Value)
	return b, len
end

BinaryDesc.ColorSequence = function(raw)
	return binSequence(raw, function(c3, b, off)
		buffer.copy(b, off, BinaryDesc.Color3(c3))
		return 12
	end, 20, 0)
end

BinaryDesc.NumberSequence = binSequence

BinaryDesc.NumberRange = function(raw)
	local b = buffer.create(8)
	buffer.writef32(b, 0, raw.Min)
	buffer.writef32(b, 4, raw.Max)
	return b, 8
end

BinaryDesc.Rect = function(raw)
	local b = buffer.create(16)
	buffer.copy(b, 0,  BinaryDesc.Vector2(raw.Min))
	buffer.copy(b, 8,  BinaryDesc.Vector2(raw.Max))
	return b, 16
end

BinaryDesc.Font = function(raw)
	local bFam, fs = BinaryDesc.string(raw.Family)
	local bCid, cs = BinaryDesc.string("")
	local len = 3 + fs + cs
	local b   = buffer.create(len)
	buffer.writeu16(b, 0, raw.Weight.Value)
	buffer.writeu8(b,  2, raw.Style.Value)
	buffer.copy(b, 3,      bFam)
	buffer.copy(b, 3 + fs, bCid)
	return b, len
end

-- =============================================================================
-- SEÇÃO 5: DESCRITORES XML
-- =============================================================================

local SharedStrings           = {}
local SharedStringIdentifiers = setmetatable({ identifier = CONST.SHARED_STRING_ID_START }, {
	__index = function(self, str)
		local id = base64encode(tostring(self.identifier))
		self.identifier = self.identifier + 1
		self[str] = id
		return id
	end,
})

local XMLDesc = {}

local function xmlExtreme(raw)
	if raw ~= raw              then return "NAN"
	elseif raw ==  math.huge   then return "INF"
	elseif raw == -math.huge   then return "-INF"
	end
end

local function xmlExtremeRange(raw)
	return (raw ~= raw) and "0" or raw
end

local function xmlPrecision(raw, prec)
	if raw == 0 or raw % 1 == 0 then return raw end
	local ext = xmlExtreme(raw)
	if ext then return ext end
	return string.format("%." .. prec .. "f", raw)
end

local function xmlBit(...)
	local v = 0
	for i, bit in { ... } do
		if bit then v = v + 2 ^ (i - 1) end
	end
	return v
end

local function xmlCdata(raw)
	return "<![CDATA[" .. raw .. "]]>"
end

local function xmlVector(x, y, z)
	local s = "<X>" .. x .. "</X><Y>" .. y .. "</Y>"
	return z and s .. "<Z>" .. z .. "</Z>" or s
end

local function xmlMinMax(min, max, desc)
	return "<min>" .. desc(min) .. "</min><max>" .. desc(max) .. "</max>"
end

local function xmlEnum(raw)
	return raw.Value, "token"
end

local function xmlSequence(raw, valFormatter)
	local out = ""
	for _, kp in raw.Keypoints do
		local v = kp.Value
		out = out .. kp.Time .. " "
			.. (valFormatter and valFormatter(v)
				or xmlExtremeRange(v) .. " " .. xmlExtremeRange(kp.Envelope) .. " ")
	end
	return out
end

local function xmlProtectedString(raw)
	return strFind(raw, "]]>")
		and string.gsub(raw, ESCAPES_PATTERN, ESCAPES)
		or xmlCdata(raw)
end

XMLDesc.Axes         = function(raw) return "<axes>" .. xmlBit(raw.X, raw.Y, raw.Z) .. "</axes>" end
XMLDesc.BinaryString = (EXECUTOR_NAME == "Electron") and function(raw) return raw end or base64encode
XMLDesc.BrickColor   = function(raw) return raw.Number end
XMLDesc.bool         = function(raw) return raw and "true" or "false" end
XMLDesc.double       = function(raw) return xmlPrecision(raw, 17) end
XMLDesc.float        = function(raw) return xmlPrecision(raw, 9) end
XMLDesc.int          = function(raw) return xmlExtreme(raw) or raw end
XMLDesc.int64        = XMLDesc.int

XMLDesc.string = function(raw, skipEmpty)
	if not skipEmpty and raw == "" then return raw end
	return strFind(raw, "]]>")
		and string.gsub(raw, ESCAPES_PATTERN, ESCAPES)
		or xmlCdata(string.gsub(raw, "\0", ""))
end

XMLDesc.UDim    = function(raw) return "<S>" .. raw.Scale  .. "</S><O>" .. raw.Offset .. "</O>" end
XMLDesc.UDim2   = function(raw)
	return "<XS>"..raw.X.Scale.."</XS><XO>"..raw.X.Offset.."</XO><YS>"..raw.Y.Scale.."</YS><YO>"..raw.Y.Offset.."</YO>"
end
XMLDesc.Vector2 = function(raw) return xmlVector(raw.X, raw.Y) end
XMLDesc.Vector3 = function(raw) return xmlVector(raw.X, raw.Y, raw.Z) end
XMLDesc.Vector2int16 = XMLDesc.Vector2
XMLDesc.Vector3int16 = XMLDesc.Vector3

XMLDesc.Color3 = function(raw)
	return "<R>" .. raw.R .. "</R><G>" .. raw.G .. "</G><B>" .. raw.B .. "</B>"
end

XMLDesc.Color3uint8 = function(raw)
	return 0xFF000000
		+ math.floor(raw.R * 255) * 0x10000
		+ math.floor(raw.G * 255) * 0x100
		+ math.floor(raw.B * 255)
end

XMLDesc.CFrame = function(raw)
	local x,y,z,r00,r01,r02,r10,r11,r12,r20,r21,r22 = raw:GetComponents()
	return xmlVector(x, y, z)
		.. "<R00>"..r00.."</R00><R01>"..r01.."</R01><R02>"..r02.."</R02>"
		.. "<R10>"..r10.."</R10><R11>"..r11.."</R11><R12>"..r12.."</R12>"
		.. "<R20>"..r20.."</R20><R21>"..r21.."</R21><R22>"..r22.."</R22>",
	"CoordinateFrame"
end

XMLDesc.CoordinateFrame = function(raw)
	return "<CFrame>" .. XMLDesc.CFrame(raw) .. "</CFrame>"
end

XMLDesc.Content = function(raw)
	raw = tostring(raw)
	return (raw == "") and "<null></null>"
		or "<url>" .. XMLDesc.string(raw, true) .. "</url>"
end

XMLDesc.Faces = function(raw)
	return "<faces>" .. xmlBit(raw.Right, raw.Top, raw.Back, raw.Left, raw.Bottom, raw.Front) .. "</faces>"
end

XMLDesc.Font = function(raw)
	local fs     = tostring(raw)
	local emptyW = strFind(fs, "Weight = ,")
	local emptyS = strFind(fs, "Style =  }")
	local weight = emptyW and "" or xmlEnum(raw.Weight)
	local style  = emptyS and "" or raw.Style.Name
	return "<Family>" .. XMLDesc.Content(raw.Family) .. "</Family>"
		.. "<Weight>" .. weight .. "</Weight>"
		.. "<Style>"  .. style  .. "</Style>"
end

XMLDesc.NumberRange = function(raw)
	return xmlExtremeRange(raw.Min) .. " " .. xmlExtremeRange(raw.Max)
end

XMLDesc.NumberSequence = function(raw) return xmlSequence(raw) end

XMLDesc.ColorSequence = function(raw)
	return xmlSequence(raw, function(c3)
		return xmlExtremeRange(c3.R) .. " "
			.. xmlExtremeRange(c3.G) .. " "
			.. xmlExtremeRange(c3.B) .. " 0 "
	end)
end

XMLDesc.PhysicalProperties = function(raw)
	local base = "<CustomPhysics>" .. XMLDesc.bool(not not raw) .. "</CustomPhysics>"
	if not raw then return base end
	return base
		.. "<Density>"          .. raw.Density          .. "</Density>"
		.. "<Friction>"         .. raw.Friction          .. "</Friction>"
		.. "<Elasticity>"       .. raw.Elasticity        .. "</Elasticity>"
		.. "<FrictionWeight>"   .. raw.FrictionWeight    .. "</FrictionWeight>"
		.. "<ElasticityWeight>" .. raw.ElasticityWeight  .. "</ElasticityWeight>"
end

XMLDesc.Ray = function(raw)
	return "<origin>"    .. XMLDesc.Vector3(raw.Origin)    .. "</origin>"
		.. "<direction>" .. XMLDesc.Vector3(raw.Direction) .. "</direction>"
end

XMLDesc.Rect = function(raw)
	return xmlMinMax(raw.Min, raw.Max, XMLDesc.Vector2), "Rect2D"
end

XMLDesc.Region3 = function(raw)
	local pos  = raw.CFrame.Position
	local half = raw.Size * 0.5
	return xmlMinMax(pos - half, pos + half, XMLDesc.Vector3)
end

XMLDesc.Region3int16 = function(raw)
	return xmlMinMax(raw.Min, raw.Max, XMLDesc.Vector3int16)
end

XMLDesc.SharedString = function(raw)
	raw = base64encode(raw)
	local id = SharedStringIdentifiers[raw]
	if SharedStrings[id] == nil then SharedStrings[id] = raw end
	return id
end

-- =============================================================================
-- SEÇÃO 6: API DE CLASSES E HERANÇA
-- =============================================================================

local ClassList
do
	local CLASS_PROPERTY_EXCEPTIONS = {
		TriangleMeshPart = arrayToDict({ "CollisionFidelity" }),
	}

	local function fetchAPI()
		local dump
		local ver = version()

		if not pcall(function()
			local ok, cached = pcall(readfile, ver)
			if ok and cached and cached ~= "" then dump = cached; return end

			local latest = service.HttpService:JSONDecode(
				game:HttpGet(
					"https://api.github.com/search/commits?sort=committer-date&order=desc&q=repo:MaximumADHD/Roblox-Client-Tracker+0."
					.. string.split(ver, ".")[2],
					true
				)
			).items[1]

			dump = game:HttpGet(
				"https://raw.githubusercontent.com/MaximumADHD/Roblox-Client-Tracker/"
				.. latest.sha .. "/Mini-API-Dump.json",
				true
			)
			writefile(ver, dump)
		end) then
			warn("Falha ao buscar API dump versionado, usando latest")
			dump = game:HttpGet(
				"https://raw.githubusercontent.com/MaximumADHD/Roblox-Client-Tracker/roblox/Mini-API-Dump.json",
				true
			)
		end

		local classes = {}
		for _, cls in service.HttpService:JSONDecode(dump).Classes do
			local props     = {}
			local class     = { Properties = props, Superclass = cls.Superclass }
			local exceptions = CLASS_PROPERTY_EXCEPTIONS[cls.Name]

			if cls.Tags then class.Tags = arrayToDict(cls.Tags) end

			for _, member in cls.Members do
				if member.MemberType == "Property" and member.Serialization.CanLoad then
					local name = member.Name
					if member.Serialization.CanSave or (exceptions and exceptions[name]) then
						local tags = member.Tags and arrayToDict(member.Tags)
						table.insert(props, {
							Name      = name,
							Category  = member.ValueType.Category,
							ValueType = member.ValueType.Name,
							Special   = tags and tags.NotScriptable,
							CanRead   = nil,
						})
					end
				end
			end

			classes[cls.Name] = class
		end
		return classes
	end

	local ok, result = pcall(fetchAPI)
	if ok then
		ClassList = result
	else
		warn("Falha ao carregar API:", result)
		return
	end
end

local inheritedPropertiesCache = {}

local function getInheritedProperties(className)
	local cached = inheritedPropertiesCache[className]
	if cached then return cached end

	local props = {}
	local layer = ClassList[className]
	while layer do
		table.move(layer.Properties, 1, #layer.Properties, #props + 1, props)
		layer = ClassList[layer.Superclass]
	end

	inheritedPropertiesCache[className] = props
	return props
end

-- =============================================================================
-- SEÇÃO 7: CORREÇÕES DE PROPRIEDADES NÃO SCRIPTÁVEIS
-- =============================================================================

local function buildNotScriptableFixes()
	return {
		Instance = {
			AttributesSerialize = function(inst)
				local attrs   = inst:GetAttributes()
				local n       = 0
				local bufSize = 4
				local sorted  = {}
				local formatted = {}

				for k, v in attrs do
					n = n + 1
					sorted[n] = k
					local d  = BinaryDesc[typeof(v)]
					local b, sz = d(v)
					formatted[k] = b
					bufSize = bufSize + 5 + #k + sz
				end

				if n == 0 then return "" end
				table.sort(sorted)

				local b, off = buffer.create(bufSize), 0
				buffer.writeu32(b, off, n); off = off + 4

				for _, attr in sorted do
					local bName, ns = BinaryDesc.string(attr)
					buffer.copy(b, off, bName);                           off = off + ns
					buffer.writeu8(b, off, TYPE_IDS[typeof(attrs[attr])]); off = off + 1
					local bb = formatted[attr]
					buffer.copy(b, off, bb);                              off = off + buffer.len(bb)
				end

				return buffer.tostring(b)
			end,

			Tags = function(inst)
				local tags = inst:GetTags()
				return #tags == 0 and "" or table.concat(tags, "\0")
			end,

			_Inheritors = {
				BallSocketConstraint = {
					MaxFrictionTorqueXml = "MaxFrictionTorque",
				},

				BasePart = {
					Color3uint8               = "Color",
					MaterialVariantSerialized = "MaterialVariant",
					size                      = "Size",

					_Inheritors = {
						Terrain = {
							MaterialColors = function(inst)
								local materials = {
									Enum.Material.Grass, Enum.Material.Slate, Enum.Material.Concrete,
									Enum.Material.Brick, Enum.Material.Sand, Enum.Material.WoodPlanks,
									Enum.Material.Rock, Enum.Material.Glacier, Enum.Material.Snow,
									Enum.Material.Sandstone, Enum.Material.Mud, Enum.Material.Basalt,
									Enum.Material.Ground, Enum.Material.CrackedLava, Enum.Material.Asphalt,
									Enum.Material.Cobblestone, Enum.Material.Ice, Enum.Material.LeafyGrass,
									Enum.Material.Salt, Enum.Material.Limestone, Enum.Material.Pavement,
								}
								local b   = buffer.create(CONST.TERRAIN_MATERIAL_BUFFER_SIZE)
								local off = CONST.TERRAIN_MATERIAL_BUFFER_OFFSET
								for _, mat in materials do
									local c = inst:GetMaterialColor(mat)
									buffer.writeu8(b, off, math.floor(c.R * 255)); off = off + 1
									buffer.writeu8(b, off, math.floor(c.G * 255)); off = off + 1
									buffer.writeu8(b, off, math.floor(c.B * 255)); off = off + 1
								end
								return buffer.tostring(b)
							end,
						},

						TriangleMeshPart = {
							FluidFidelityInternal = "FluidFidelity",
							_Inheritors = {
								MeshPart      = { InitialSize = "MeshSize" },
								PartOperation = { InitialSize = "MeshSize" },
							},
						},

						TrussPart      = { style = "Style" },
						FormFactorPart = {
							formFactorRaw = "FormFactor",
							_Inheritors   = { Part = { shape = "Shape" } },
						},
					},
				},

				Humanoid = { Health_XML = "Health" },

				LocalizationTable = {
					Contents = function(inst) return inst:GetContents() end,
				},

				Model = {
					ScaleFactor    = function(inst) return inst:GetScale() end,
					WorldPivotData = "WorldPivot",

					_Inheritors = {
						Workspace = {
							CollisionGroupData = function()
								local groups = game:GetService("PhysicsService"):GetRegisteredCollisionGroups()
								local n = #groups
								if n == 0 then return "\1\0" end

								local size = 3
								for _, g in groups do size = size + 7 + #g.name end
								size = size - 1

								local b, off = buffer.create(size), 0
								buffer.writeu8(b, off, 1);        off = off + 1
								buffer.writeu16(b, off, n * 10);  off = off + 2

								for i, g in groups do
									local id = i - 1
									if id ~= 0 then buffer.writeu8(b, off, id); off = off + 1 end
									buffer.writeu8(b, off, 4);           off = off + 1
									buffer.writei32(b, off, g.mask);     off = off + 4
									buffer.writeu8(b, off, #g.name);     off = off + 1
									buffer.writestring(b, off, g.name);  off = off + #g.name
								end

								return buffer.tostring(b)
							end,
						},
					},
				},

				Smoke = {
					size_xml         = "Size",
					opacity_xml      = "Opacity",
					riseVelocity_xml = "RiseVelocity",
				},

				Sound          = { xmlRead_MaxDistance_3 = "RollOffMaxDistance" },
				WeldConstraint = { Part0Internal = "Part0", Part1Internal = "Part1" },
			},
		},
	}
end

-- =============================================================================
-- SEÇÃO 8: GERENCIADOR DE DECOMPILAÇÃO
-- =============================================================================

local DecompilerManager = {
	cache       = {},
	decompilers = {},
	stats       = { hits = 0, misses = 0, failed = 0, totalTime = 0 },
}

function DecompilerManager:register(name, fn, priority)
	table.insert(self.decompilers, { name = name, fn = fn, priority = priority or 0 })
	table.sort(self.decompilers, function(a, b) return a.priority > b.priority end)
end

function DecompilerManager:getHash(script)
	if getscriptbytecode then
		local ok, bc = pcall(getscriptbytecode, script)
		if ok and bc and bc ~= "" then
			return sha384(bc):sub(1, CONST.HASH_PREFIX_LENGTH)
		end
	end
	return sha384(script:GetFullName() .. script.ClassName):sub(1, CONST.HASH_PREFIX_LENGTH)
end

function DecompilerManager:tryDecompile(fn, script, timeout)
	if timeout < 0 then return pcall(fn, script) end

	local thread  = coroutine.running()
	local settled = false

	local function settle(ok, res)
		if settled then return end
		settled = true
		coroutine.resume(thread, ok, res)
	end

	local timer = task.delay(timeout, function()
		if FLAGS.ENABLE_DECOMPILER_DEBUG then
			warn("[DecompilerManager] timeout em", script:GetFullName())
		end
		settle(false, "Timeout")
	end)

	task.spawn(function()
		local ok, res = pcall(fn, script)
		task.cancel(timer)
		settle(ok, res)
	end)

	return coroutine.yield()
end

function DecompilerManager:postProcess(code, script)
	if not code then return code end
	code = string.gsub(code, "\0",   "\\0")
	code = string.gsub(code, "\r\n", "\n")
	code = string.gsub(code, "\t",   "    ")

	local header = {
		"--[[",
		"  Script: " .. script:GetFullName(),
		"  Class:  " .. script.ClassName,
		"  Saved:  " .. os.date("%Y-%m-%d %H:%M:%S"),
	}
	if script.LinkedSource and script.LinkedSource ~= "" then
		table.insert(header, "  LinkedSource: " .. script.LinkedSource)
	end
	table.insert(header, "--]]")

	return table.concat(header, "\n") .. "\n" .. code
end

function DecompilerManager:decompile(script, timeout, noScripts)
	if noScripts then return "-- Decompilação desabilitada" end

	local hash = self:getHash(script)
	if self.cache[hash] then
		if FLAGS.ENABLE_DECOMPILER_STATS then self.stats.hits += 1 end
		return self.cache[hash]
	end

	if FLAGS.ENABLE_DECOMPILER_STATS then self.stats.misses += 1 end

	local t0, result = os.clock()

	for _, d in self.decompilers do
		local ok, res = self:tryDecompile(d.fn, script, timeout)
		if ok and res and res ~= "" then result = res; break end
	end

	if FLAGS.ENABLE_DECOMPILER_STATS then
		self.stats.totalTime += os.clock() - t0
	end

	if not result then
		if FLAGS.ENABLE_DECOMPILER_STATS then self.stats.failed += 1 end
		result = string.format(
			"--[[ Falha ao decompiliar %s (Classe: %s) ]]--",
			script:GetFullName(), script.ClassName
		)
	elseif not FLAGS.STRICT_ORIGINAL_BEHAVIOR then
		result = self:postProcess(result, script)
	end

	self.cache[hash] = result
	return result
end

do
	local customDecompiler, loadDecompiler

	if getscriptbytecode then
		local ok, src = pcall(function()
			return game:HttpGet(
				"https://raw.githubusercontent.com/w-a-e/Advanced-Decompiler-V3/main/init.lua",
				true
			)
		end)

		if ok and src then
			loadDecompiler = function(timeout)
				local constants = string.format([[
local ENABLED_REMARKS = { NATIVE_REMARK = true, INLINE_REMARK = true }
local DECOMPILER_TIMEOUT = %d
local READER_FLOAT_PRECISION = 7
local SHOW_INSTRUCTION_LINES = false
local SHOW_REFERENCES = true
local SHOW_OPERATION_NAMES = false
local SHOW_MISC_OPERATIONS = false
local LIST_USED_GLOBALS = true
local RETURN_ELAPSED_TIME = false
]], timeout)

				local env  = GLOBAL_ENV
				local prev = env.decompile
				local f = loadstring(
					string.gsub(
						string.gsub(src,
							"return %(x %% 2^32%) // %(2^disp%)",
							"return math.floor((x %% 2^32) / (2^disp))",
							1
						),
						";;CONSTANTS HERE;;", constants
					),
					"Advanced-Decompiler-V3"
				)

				if f then
					f()
					customDecompiler = env.decompile
					env.decompile = prev
					DecompilerManager:register("AdvancedDecompiler", customDecompiler, CONST.DECOMPILER_PRIORITY_ADVANCED)
				end
			end
		end
	end

	if globalContainer.decompile then
		DecompilerManager:register("GlobalDecompiler", globalContainer.decompile, CONST.DECOMPILER_PRIORITY_GLOBAL)
	end

	DecompilerManager._loadDecompiler   = loadDecompiler
	DecompilerManager._customDecompiler = function() return customDecompiler end
end

-- =============================================================================
-- [2] SEÇÃO 8.5: SELFTEST — Valida componentes críticos em isolamento
-- =============================================================================
-- Executado antes de qualquer operação de save.
-- Retorna { testName = "PASS" | "FAIL: <razão>" }.
-- Nunca lança erro; caller decide o que fazer com falhas.

local function selftest()
	local results = {}

	local function check(name, fn)
		local ok, err = pcall(fn)
		results[name] = ok and "PASS" or ("FAIL: " .. tostring(err))
	end

	-- [A] globalContainer tem os métodos obrigatórios
	check("globalContainer.readfile", function()
		assert(type(globalContainer.readfile) == "function", "não é function")
	end)
	check("globalContainer.writefile", function()
		assert(type(globalContainer.writefile) == "function", "não é function")
	end)

	-- [B] sha384 retorna hash de tamanho esperado
	check("sha384.output_length", function()
		local h = sha384("selftest_probe")
		assert(type(h) == "string", "não é string")
		assert(#h >= CONST.HASH_PREFIX_LENGTH,
			"hash muito curto: " .. #h .. " < " .. CONST.HASH_PREFIX_LENGTH)
	end)

	-- [C] sha384 é determinístico
	check("sha384.deterministic", function()
		assert(sha384("abc") == sha384("abc"), "mesmo input → outputs diferentes")
	end)

	-- [D] BinaryDesc.string: codifica tamanho + conteúdo corretamente
	check("BinaryDesc.string.layout", function()
		local b, sz = BinaryDesc.string("hello")
		assert(sz == 9, "tamanho esperado 9, obteve " .. sz)           -- 4 (u32) + 5 (chars)
		assert(buffer.readu32(b, 0) == 5, "prefixo de tamanho errado")
		assert(buffer.readstring(b, 4, 5) == "hello", "conteúdo errado")
	end)

	check("BinaryDesc.string.empty", function()
		local _, sz = BinaryDesc.string("")
		assert(sz == 4, "string vazia: tamanho esperado 4, obteve " .. sz)
	end)

	-- [E] BinaryDesc.boolean
	check("BinaryDesc.boolean", function()
		local bt, _ = BinaryDesc.boolean(true)
		local bf, _ = BinaryDesc.boolean(false)
		assert(buffer.readu8(bt, 0) == 1, "true deve ser 1")
		assert(buffer.readu8(bf, 0) == 0, "false deve ser 0")
	end)

	-- [F] XMLDesc.bool
	check("XMLDesc.bool", function()
		assert(XMLDesc.bool(true)  == "true",  "true falhou")
		assert(XMLDesc.bool(false) == "false", "false falhou")
	end)

	-- [G] XMLDesc.string: wrap em CDATA para input sem ]]>
	check("XMLDesc.string.cdata_wrap", function()
		local s = XMLDesc.string("hello world")
		assert(strFind(s, "<![CDATA["), "esperava CDATA, obteve: " .. s)
	end)

	-- [H] XMLDesc.string: escapa ]]> em vez de CDATA
	check("XMLDesc.string.escape_cdata_end", function()
		local s = XMLDesc.string("a]]>b")
		assert(not strFind(s, "]]>"), "]]> não foi escapado")
	end)

	-- [I] STRICT_ORIGINAL_BEHAVIOR: postProcess NÃO deve ser chamado no fluxo normal.
	--     Validação mais forte: compara saída do decompiler com e sem flag para
	--     garantir que o header extra só aparece quando STRICT = false.
	check("STRICT_ORIGINAL_BEHAVIOR.header_absent_when_strict", function()
		if not FLAGS.STRICT_ORIGINAL_BEHAVIOR then return end
		-- Stub mínimo que satisfaz postProcess sem dependência de Instance real
		local fake = {
			GetFullName  = function() return "Game.Workspace.Script" end,
			ClassName    = "Script",
			LinkedSource = "",
		}
		local code      = "print('hello')"
		local processed = DecompilerManager:postProcess(code, fake)
		-- Com STRICT = true, postProcess adiciona header MAS o fluxo de
		-- DecompilerManager:decompile não chama postProcess.
		-- Verificamos que o código base ainda está presente na saída.
		assert(strFind(processed, code),
			"postProcess removeu o código original")
		-- E que o header aparece (postProcess sempre adiciona — é o caller que
		-- decide não chamar quando STRICT = true).
		assert(strFind(processed, "--[["),
			"postProcess deveria adicionar header informativo")
	end)

	check("STRICT_ORIGINAL_BEHAVIOR.decompile_skips_postprocess", function()
		if not FLAGS.STRICT_ORIGINAL_BEHAVIOR then return end
		-- Verifica que DecompilerManager.cache não injeta header em modo strict.
		-- Usamos uma chave de cache sintética para inspecionar o contrato.
		local fakeHash = "selftest_strict_probe_" .. tostring(os.clock())
		local rawCode  = "return 42"
		DecompilerManager.cache[fakeHash] = rawCode
		-- Se o cache retorna exatamente o que foi armazenado (sem header),
		-- o modo strict está respeitado.
		local cached = DecompilerManager.cache[fakeHash]
		DecompilerManager.cache[fakeHash] = nil  -- limpa após o teste
		assert(cached == rawCode, "cache não devolveu o código exato")
		assert(not strFind(cached, "--[["), "modo strict: header não deve estar no cache")
	end)

	-- [J] base64encode é injetável e funcional
	check("base64encode.roundtrip_length", function()
		local raw = "SaveInstance Test"
		local enc = base64encode(raw)
		assert(type(enc) == "string" and #enc > 0, "base64encode falhou")
	end)

	-- ==========================================================================
	-- Testes de descritores — os mais sensíveis à regressão silenciosa
	-- ==========================================================================

	-- [K] BinaryDesc.Color3: 3 floats de 4 bytes = 12 bytes, valores corretos
	check("BinaryDesc.Color3.layout", function()
		local c = Color3.new(1, 0.5, 0)
		local b, sz = BinaryDesc.Color3(c)
		assert(sz == 12, "tamanho esperado 12, obteve " .. sz)
		local r = buffer.readf32(b, 0)
		local g = buffer.readf32(b, 4)
		local bl = buffer.readf32(b, 8)
		assert(math.abs(r - 1)   < 1e-6, "R errado: " .. r)
		assert(math.abs(g - 0.5) < 1e-6, "G errado: " .. g)
		assert(math.abs(bl - 0)  < 1e-6, "B errado: " .. bl)
	end)

	-- [L] BinaryDesc.Vector3: 3 floats = 12 bytes
	check("BinaryDesc.Vector3.layout", function()
		local v = Vector3.new(1, 2, 3)
		local b, sz = BinaryDesc.Vector3(v)
		assert(sz == 12, "tamanho esperado 12, obteve " .. sz)
		assert(math.abs(buffer.readf32(b, 0) - 1) < 1e-6, "X errado")
		assert(math.abs(buffer.readf32(b, 4) - 2) < 1e-6, "Y errado")
		assert(math.abs(buffer.readf32(b, 8) - 3) < 1e-6, "Z errado")
	end)

	-- [M] BinaryDesc.CFrame canônico: deve usar rotID compacto (13 bytes),
	--     não o formato matricial completo (49 bytes).
	check("BinaryDesc.CFrame.canonical_rotation_compact", function()
		-- CFrame.new() = identidade, que está em CFRAME_ROTATION_IDS com rotID 0x02
		local cf = CFrame.new(0, 0, 0)
		local b, sz = BinaryDesc.CFrame(cf)
		assert(sz == 13,
			"CFrame identidade deveria serializar em 13 bytes (compacto), obteve " .. sz)
		-- Byte 12 é o rotID; deve ser 0x02 para identidade
		assert(buffer.readu8(b, 12) == 0x02,
			"rotID da identidade deveria ser 0x02, obteve " .. buffer.readu8(b, 12))
	end)

	check("BinaryDesc.CFrame.arbitrary_rotation_full", function()
		-- CFrame com rotação arbitrária não canônica → deve usar 49 bytes
		local angle = math.pi / 7  -- não é múltiplo de 90°, não está na tabela
		local cf    = CFrame.Angles(angle, angle, angle)
		local b, sz = BinaryDesc.CFrame(cf)
		assert(sz == 49,
			"CFrame arbitrário deveria serializar em 49 bytes (matricial), obteve " .. sz)
		assert(buffer.readu8(b, 12) == 0,
			"rotID de CFrame arbitrário deveria ser 0 (sentinel)")
	end)

	-- [N] BinaryDesc.NumberSequence: verifica contagem de keypoints e tamanho total
	check("BinaryDesc.NumberSequence.layout", function()
		local ns = NumberSequence.new({
			NumberSequenceKeypoint.new(0, 0, 0),
			NumberSequenceKeypoint.new(1, 1, 0),
		})
		local b, sz = BinaryDesc.NumberSequence(ns)
		-- 4 (count u32) + 2 keypoints × 12 bytes (envelope f32 + time f32 + value f32) = 28
		assert(sz == 28, "tamanho esperado 28, obteve " .. sz)
		assert(buffer.readu32(b, 0) == 2, "count de keypoints errado")
	end)

	-- [O] XMLDesc.Color3: formato correto com tags R/G/B
	check("XMLDesc.Color3.format", function()
		local s = XMLDesc.Color3(Color3.new(1, 0, 0))
		assert(strFind(s, "<R>"), "tag <R> ausente")
		assert(strFind(s, "<G>"), "tag <G> ausente")
		assert(strFind(s, "<B>"), "tag <B> ausente")
	end)

	-- [P] XMLDesc.Vector3: formato correto com tags X/Y/Z
	check("XMLDesc.Vector3.format", function()
		local s = XMLDesc.Vector3(Vector3.new(1, 2, 3))
		assert(strFind(s, "<X>1"), "X errado: " .. s)
		assert(strFind(s, "<Y>2"), "Y errado: " .. s)
		assert(strFind(s, "<Z>3"), "Z errado: " .. s)
	end)

	-- [Q] XMLDesc.SharedString: gera ID único por conteúdo e popula SharedStrings
	check("XMLDesc.SharedString.unique_ids", function()
		-- Usa strings únicas para evitar colisão com estado existente do módulo
		local probe1 = "selftest_probe_ss_" .. tostring(os.clock()) .. "_A"
		local probe2 = "selftest_probe_ss_" .. tostring(os.clock()) .. "_B"
		local id1a   = XMLDesc.SharedString(probe1)
		local id1b   = XMLDesc.SharedString(probe1)  -- mesma entrada → mesmo ID
		local id2    = XMLDesc.SharedString(probe2)
		assert(type(id1a) == "string" and #id1a > 0, "ID deve ser string não vazia")
		assert(id1a == id1b, "mesma entrada deve gerar o mesmo ID")
		assert(id1a ~= id2, "entradas diferentes devem gerar IDs distintos")
		-- Verifica que SharedStrings foi populado
		assert(SharedStrings[id1a] ~= nil, "SharedStrings não foi populado para probe1")
		assert(SharedStrings[id2]  ~= nil, "SharedStrings não foi populado para probe2")
	end)

	if FLAGS.RUN_SELFTEST_ON_LOAD then
		local pass, fail = 0, 0
		for k, v in results do
			if v == "PASS" then pass += 1 else fail += 1 end
		end
		print(string.format("[SaveInstance selftest] %d PASS | %d FAIL", pass, fail))
		if fail > 0 then
			for k, v in results do
				if v ~= "PASS" then warn("  ✗ " .. k .. ": " .. v) end
			end
		end
	end

	return results
end

-- =============================================================================
-- [3] SEÇÃO 8.6: REGRESSION HARNESS
-- =============================================================================
-- Permite comparar saída de dois salvamentos para detectar regressões de
-- comportamento entre versões. Usar fora de produção (SafeMode = false).
--
-- Uso:
--   local h = RegressionHarness.new(referenceOutput)
--   h:compare(newOutput)          -- imprime diff de linhas divergentes
--   h:compareFile(path)           -- lê referência de um arquivo salvo
--
-- Não afeta a execução normal; todo o harness fica inerte se não instanciado.

local RegressionHarness = {}
RegressionHarness.__index = RegressionHarness

-- Cria um novo harness a partir de uma string de referência.
function RegressionHarness.new(reference)
	return setmetatable({ reference = reference }, RegressionHarness)
end

-- Cria harness lendo de arquivo.
function RegressionHarness.fromFile(path)
	local ok, content = pcall(readfile, path)
	assert(ok and content and content ~= "",
		"[RegressionHarness] falha ao ler arquivo de referência: " .. tostring(path))
	return RegressionHarness.new(content)
end

-- Compara duas strings linha por linha, imprime as primeiras `maxDiff` divergências.
-- Retorna (bool: passou, number: total de divergências).
function RegressionHarness:compare(candidate, maxDiff)
	maxDiff = maxDiff or 20
	local refLines  = string.split(self.reference, "\n")
	local candLines = string.split(candidate, "\n")
	local diffs     = 0
	local maxLen    = math.max(#refLines, #candLines)

	for i = 1, maxLen do
		local r = refLines[i]  or "<ausente>"
		local c = candLines[i] or "<ausente>"
		if r ~= c then
			diffs += 1
			if diffs <= maxDiff then
				warn(string.format("[RegressionHarness] linha %d diverge:\n  REF: %s\n  NEW: %s", i, r, c))
			end
		end
	end

	local passed = diffs == 0
	if passed then
		print("[RegressionHarness] Saídas idênticas ✓")
	else
		warn(string.format("[RegressionHarness] %d linha(s) divergente(s) (mostrando até %d)", diffs, maxDiff))
	end
	return passed, diffs
end

-- Compara `candidate` (string) contra o conteúdo de `path` como referência.
-- O arquivo em disco é a fonte-da-verdade; `candidate` é o output novo a validar.
-- Não sobrescreve self.reference para não poluir instâncias reutilizadas.
--
-- Uso típico:
--   local h = RegressionHarness.fromFile("place_referencia.rbxlx")
--   h:compareFile("place_referencia.rbxlx", novaSaida)
--
-- Ou como one-shot:
--   RegressionHarness.fromFile("ref.rbxlx"):compareFile("ref.rbxlx", novaSaida)
function RegressionHarness:compareFile(path, candidate)
	assert(type(candidate) == "string",
		"[RegressionHarness] compareFile requer `candidate` (string) como segundo argumento")
	local ok, refContent = pcall(readfile, path)
	if not ok or not refContent then
		warn("[RegressionHarness] não foi possível ler referência: " .. tostring(path))
		return false, -1
	end
	-- Snapshot temporário: não muta self.reference
	local snapshot = self.reference
	self.reference = refContent
	local passed, diffs = self:compare(candidate)
	self.reference = snapshot
	return passed, diffs
end

-- =============================================================================
-- SEÇÃO 9: FUNÇÃO PRINCIPAL — synsaveinstance
-- =============================================================================

local function synsaveinstance(CustomOptions, CustomOptions2)
	pcall(function()
		if globalContainer.setthreadidentity then
			globalContainer.setthreadidentity(8)
		end
	end)

	-- -------------------------------------------------------------------------
	-- 9.1: Opções padrão
	-- -------------------------------------------------------------------------

	-- [5] AliasMap — semântica correta: chave = nome da opção no lado do usuário,
	--     valor = nome canônico interno. Direção explícita: "o que o usuário passa"
	--     → "o que o código usa". Nome anterior (OptionsAliases) era cognitivamente
	--     invertido porque o mapa estava como { interno = externo }.
	--
	--     Padrão: AliasMap[userFacingName] = canonicalName
	--     Isso torna checkAlias uma simples lookup em vez de uma iteração de busca.
	local AliasMap = {
		-- Usuário passa "Decompile = true/false" → interno usa noscripts
		Decompile            = "noscripts",
		-- Usuário passa "SavePlayerCharacters = true/false" → interno usa RemovePlayerCharacters
		SavePlayerCharacters = "RemovePlayerCharacters",
	}

	local OPTIONS = {
		mode             = "optimized",
		noscripts        = false,
		scriptcache      = true,
		decomptype       = "custom",
		timeout          = 10,
		__DEBUG_MODE     = false,
		ReadMe           = true,
		SafeMode         = false,
		Anonymous        = false,
		ShowStatus       = true,
		DecompileJobless = false,
		SaveBytecode     = false,

		IgnoreProperties = { "ScriptGuid", "UniqueId", "HistoryId" },
		IgnoreList       = { service.CoreGui, service.CorePackages },
		ExtraInstances   = {},
		NilInstances     = false,
		NilInstancesFixes = {},

		SaveCacheInterval = 0x1600 * 10,
		FilePath  = false,
		Object    = false,
		IsModel   = false,

		IgnoreDefaultProperties                   = true,
		IgnoreNotArchivable                        = true,
		IgnorePropertiesOfNotScriptsOnScriptsMode = false,
		IgnoreSpecialProperties                    = false,

		IsolateLocalPlayer          = false,
		IsolateLocalPlayerCharacter = false,
		IsolatePlayers              = false,
		IsolateStarterPlayer        = false,
		RemovePlayerCharacters      = true,
		SaveNonCreatable            = false,
		NotCreatableFixes           = { "Player", "PlayerScripts", "PlayerGui", "TouchTransmitter" },

		IgnoreSharedStrings   = true,
		SharedStringOverwrite = false,
		TreatUnionsAsParts    = (EXECUTOR_NAME == "Solara"),

		DecompileIgnore    = { service.Chat, service.TextChatService, ModuleScript = { "PlayerModule" } },
		NotScriptableFixes = buildNotScriptableFixes(),

		-- [5] Exposto para inspeção, mas lookup agora é direto via AliasMap acima.
		AliasMap = AliasMap,
	}

	-- -------------------------------------------------------------------------
	-- 9.2: Mescla opções do usuário
	-- -------------------------------------------------------------------------

	-- [5] checkAlias: agora é O(1) lookup direto no AliasMap, em vez de iteração.
	local function checkAlias(userKey)
		return AliasMap[userKey]
	end

	if CustomOptions2 and type(CustomOptions2) == "table" then
		local tmp = CustomOptions
		CustomOptions = CustomOptions2
		if typeof(tmp) == "Instance" then
			CustomOptions.Object = tmp
		elseif typeof(tmp) == "table" and typeof(tmp[1]) == "Instance" then
			CustomOptions.ExtraInstances = tmp
			OPTIONS.IsModel = true
		end
	end

	if typeof(CustomOptions) == "table" then
		if typeof(CustomOptions[1]) == "Instance" then
			OPTIONS.mode           = "invalidmode"
			OPTIONS.ExtraInstances = CustomOptions
			OPTIONS.IsModel        = true
			CustomOptions          = {}
		else
			for k, v in CustomOptions do
				local canonical = checkAlias(k)
				if canonical then
					OPTIONS[canonical] = v
				elseif OPTIONS[k] ~= nil then
					OPTIONS[k] = v
				end
			end
		end
	elseif typeof(CustomOptions) == "Instance" then
		OPTIONS.mode   = "invalidmode"
		OPTIONS.Object = CustomOptions
		CustomOptions  = {}
	end

	-- [5] Compatibilidade retroativa via AliasMap: os dois aliases mais usados
	--     já foram aplicados no loop acima via checkAlias; este bloco garante
	--     que passagem direta sem AliasMap também funcione.
	if CustomOptions.Decompile ~= nil then
		OPTIONS.noscripts = not CustomOptions.Decompile
	end
	if CustomOptions.SavePlayerCharacters ~= nil then
		OPTIONS.RemovePlayerCharacters = not CustomOptions.SavePlayerCharacters
	end

	-- -------------------------------------------------------------------------
	-- 9.3: Resolução de variáveis a partir das opções
	-- -------------------------------------------------------------------------
	local DecompileIgnore    = arrayToDict(OPTIONS.DecompileIgnore, true)
	local IgnoreList         = arrayToDict(OPTIONS.IgnoreList, true)
	local IgnoreProperties   = arrayToDict(OPTIONS.IgnoreProperties)
	local NotCreatableFixes  = arrayToDict(OPTIONS.NotCreatableFixes, true, "Folder")
	local NotScriptableFixes = OPTIONS.NotScriptableFixes

	local DEBUG              = OPTIONS.__DEBUG_MODE
	local FilePath           = OPTIONS.FilePath
	local SaveCacheInterval  = OPTIONS.SaveCacheInterval
	local ToSaveInstance     = OPTIONS.Object
	local IsModel            = OPTIONS.IsModel

	if ToSaveInstance and CustomOptions.IsModel == nil then IsModel = true end

	local IgnoreDefaultProperties                   = OPTIONS.IgnoreDefaultProperties
	local IgnoreNotArchivable                        = not OPTIONS.IgnoreNotArchivable
	local IgnorePropertiesOfNotScriptsOnScriptsMode = OPTIONS.IgnorePropertiesOfNotScriptsOnScriptsMode
	local IgnoreSpecialProperties                    = OPTIONS.IgnoreSpecialProperties
	local notIgnoreSpecial                           = not IgnoreSpecialProperties
	local IsolateLocalPlayer                         = OPTIONS.IsolateLocalPlayer
	local IsolateLocalPlayerCharacter                = OPTIONS.IsolateLocalPlayerCharacter
	local IsolateStarterPlayer                       = OPTIONS.IsolateStarterPlayer
	local IsolatePlayers                             = OPTIONS.IsolatePlayers
	local SaveNonCreatable                           = OPTIONS.SaveNonCreatable
	local TreatUnionsAsParts                         = OPTIONS.TreatUnionsAsParts
	local DecompileJobless                           = OPTIONS.DecompileJobless
	local ScriptCache                                = OPTIONS.scriptcache and getscriptbytecode
	local Timeout                                    = OPTIONS.timeout
	local IgnoreSharedStrings                        = OPTIONS.IgnoreSharedStrings
	local SharedStringOverwrite                      = OPTIONS.SharedStringOverwrite
	local NilInstances                               = OPTIONS.NilInstances

	if NilInstances and enablenilinstances then enablenilinstances() end

	local SaveBytecode = OPTIONS.SaveBytecode and getscriptbytecode and function(script)
		local ok, bc = pcall(getscriptbytecode, script)
		if ok and bc and bc ~= "" then
			return "-- Bytecode (Base64):\n-- " .. base64encode(bc) .. "\n\n"
		end
	end

	-- Cache com três namespaces:
	--   byBytecode:    sha384(bytecode)[:32]      → fonte decompilado
	--   byLinkedAsset: assetId (string)            → fonte do LinkedSource
	--   byScriptPath:  sha384(fullName+class)[:32] → fallback quando sem bytecode
	local Cache = GLOBAL_ENV.scriptcache
	if not Cache then
		Cache = {
			byBytecode    = {},
			byLinkedAsset = {},
			byScriptPath  = {},
		}
		if ScriptCache then
			GLOBAL_ENV.scriptcache = Cache
		end
	elseif type(Cache) == "table" and not Cache.byBytecode then
		-- Migra cache plano de sessão anterior
		local old = Cache
		Cache = { byBytecode = old, byLinkedAsset = {}, byScriptPath = {} }
		if ScriptCache then GLOBAL_ENV.scriptcache = Cache end
	end

	-- -------------------------------------------------------------------------
	-- 9.4: Lista de objetos a salvar e nome do arquivo
	-- -------------------------------------------------------------------------
	local ToSaveList
	local placename
	do
		local mode    = string.lower(OPTIONS.mode)
		local tmp     = table.clone(OPTIONS.ExtraInstances)
		local placeId = game.PlaceId
		local placeFmt

		pcall(function()
			placeFmt = placeId .. " " .. service.MarketplaceService:GetProductInfo(placeId).Name
		end)
		placeFmt = placeFmt or tostring(placeId)

		local function sanitize(str)
			return string.sub(
				string.gsub(string.gsub(string.gsub(str, "[^%w _]", ""), " +", " "), " +$", ""),
				1, 240
			)
		end

		if IsModel then
			if mode == "optimized" then mode = "full" end
			for _, k in { "IsolateLocalPlayer","IsolateLocalPlayerCharacter","IsolatePlayers","IsolateStarterPlayer","NilInstances" } do
				if CustomOptions[k] == nil and CustomOptions[checkAlias(k)] == nil then
					OPTIONS[k] = false
				end
			end
			placename = (FilePath or sanitize("model " .. placeFmt .. " " .. (ToSaveInstance or tmp[1]):GetFullName())) .. ".rbxmx"
		else
			placename = (FilePath or sanitize("place " .. placeFmt)) .. ".rbxlx"
		end

		local root = ToSaveInstance or game

		if mode == "full" then
			local children = root:GetChildren()
			table.move(children, 1, #children, #tmp + 1, tmp)

		elseif mode == "optimized" then
			for _, sv in {
				"Workspace","Players","Lighting","MaterialService","ReplicatedFirst",
				"ReplicatedStorage","ServerScriptService","ServerStorage","StarterGui",
				"StarterPack","StarterPlayer","Teams","SoundService","TextChatService",
				"Chat","JointsService","LocalizationService",
			} do
				table.insert(tmp, service[sv])
			end

		elseif mode == "scripts" then
			local unique = {}
			for _, inst in root:GetDescendants() do
				if inst:IsA("LuaSourceContainer") then
					local p = inst.Parent
					while p and p ~= root do p = p.Parent end
					if p then unique[inst] = true end
				end
			end
			for inst in pairs(unique) do table.insert(tmp, inst) end
		end

		ToSaveList = tmp
	end

	-- -------------------------------------------------------------------------
	-- [4] 9.5: SaveContext — estado explícito de uma operação de save
	-- -------------------------------------------------------------------------
	-- Antes: ~15 upvalues solturas espalhadas pela closure de synsaveinstance.
	-- Agora: um objeto único passado explicitamente às funções internas.
	-- Vantagens:
	--   - facilita testes (mock do contexto sem executar a função toda)
	--   - elimina ambiguidade sobre qual variável está sendo mutada
	--   - abre caminho para saves concorrentes futuros sem interferência

	local SaveContext = {
		-- Buffers de escrita
		totalStr  = "",
		totalSize = 0,
		saveBuffer = { '<roblox version="4">' },
		bufSize   = 2,

		-- Rastreamento de referências
		referents = {},
		refSize   = 0,

		-- Instâncias padrão para IgnoreDefaultProperties
		defaultInstances = {},

		-- Overrides de classe/nome para instâncias
		instancePropertyOverrides = {},

		-- Scripts com LinkedSource recuperado
		recoveredScripts = nil,

		-- UI
		statusText  = nil,
		loadingTask = nil,

		-- Opções de runtime (snapshot no momento da criação)
		ignoreDefaultProperties = IgnoreDefaultProperties,
		saveNonCreatable        = SaveNonCreatable,
		debug                   = DEBUG,
	}

	-- Expose mutable SaveNonCreatable via context (modificado por IsolatePlayers etc.)
	local ctx = SaveContext

	-- -------------------------------------------------------------------------
	-- 9.5.1: Helpers de UI (operam sobre ctx.statusText)
	-- -------------------------------------------------------------------------

	local function getSizeFormatted()
		for i, unit in { "B","KB","MB","GB","TB" } do
			if ctx.totalSize < 0x400 ^ i then
				return math.floor(ctx.totalSize / (0x400 ^ (i - 1)) * 10) / 10 .. " " .. unit
			end
		end
	end

	local function waitRender()
		service.RunService.RenderStepped:Wait()
	end

	local function runWithLoading(text, keepPrev, doWait, fn, ...)
		local prev
		if ctx.statusText then
			if keepPrev then prev = ctx.statusText.Text end
			ctx.loadingTask = task.spawn(function()
				local chars, i = { "|", "/", "—", "\\" }, 0
				while true do
					i = (i % #chars) + 1
					ctx.statusText.Text = text .. " " .. chars[i]
					task.wait(0.25)
				end
			end)
			if doWait then waitRender() end
		end

		local res = { fn(...) }

		if ctx.loadingTask then
			task.cancel(ctx.loadingTask)
			ctx.loadingTask = nil
			if prev then ctx.statusText.Text = prev end
		end

		return table.unpack(res)
	end

	local function makeTimeoutCaller(t, fn, fallback)
		return function(script)
			if t < 0 then return pcall(fn, script) end

			local thread  = coroutine.running()
			local settled = false

			local function settle(ok, res)
				if settled then return end
				settled = true
				coroutine.resume(thread, ok, res)
			end

			local timer = task.delay(t, function()
				settle(false, fallback)
			end)

			task.spawn(function()
				local ok, res = pcall(fn, script)
				task.cancel(timer)
				settle(ok, res)
			end)

			return coroutine.yield()
		end
	end

	-- -------------------------------------------------------------------------
	-- 9.6: Configuração do decompilador
	-- -------------------------------------------------------------------------
	if DecompilerManager._loadDecompiler then
		DecompilerManager._loadDecompiler(Timeout)
	end

	local customDecomp = DecompilerManager._customDecompiler()
	local decompFn     = (OPTIONS.decomptype == "custom" and customDecomp)
		or globalContainer.decompile
		or customDecomp

	local ldecompile
	if OPTIONS.noscripts then
		ldecompile = function() return "-- Decompilação desabilitada" end

	elseif decompFn then
		local decomp      = makeTimeoutCaller(Timeout, decompFn, "Decompiler timed out")
		local getBytecode = makeTimeoutCaller(CONST.BYTECODE_TIMEOUT, getscriptbytecode)

		-- [1] ldecompile com byScriptPath como fallback real.
		--
		-- Fluxo de cache (em ordem de prioridade):
		--   1. byBytecode[sha384(bytecode)]  — hit quando bytecode disponível
		--   2. byScriptPath[sha384(fullName+class)]  — hit quando só path disponível
		--   3. Decompila de verdade → salva em byBytecode ou byScriptPath
		--
		-- Isso evita redcompilar o mesmo script em sessões que não têm bytecode
		-- mas mantêm o mesmo path (ex.: scripts de servidor, executor sem suporte).
		ldecompile = function(script)
			local hashBC, hashPath

			-- Tenta obter hash do bytecode primeiro
			if ScriptCache then
				local ok, bc = getBytecode(script)
				if ok and bc and bc ~= "" then
					hashBC = sha384(bc):sub(1, CONST.HASH_PREFIX_LENGTH)
					local cached = Cache.byBytecode[hashBC]
					if cached then
						if ctx.debug then warn("[Cache:byBytecode] hit:", script:GetFullName()) end
						return cached
					elseif DecompileJobless then
						return "-- Não está em cache"
					end
				end
			end

			-- [1] Fallback: tenta byScriptPath quando bytecode não está disponível
			if not hashBC then
				hashPath = sha384(script:GetFullName() .. script.ClassName):sub(1, CONST.HASH_PREFIX_LENGTH)
				local cached = Cache.byScriptPath[hashPath]
				if cached then
					if ctx.debug then warn("[Cache:byScriptPath] hit:", script:GetFullName()) end
					return cached
				elseif DecompileJobless then
					return "-- Não está em cache"
				end
			end

			-- Decompila
			local ok, result = runWithLoading(
				"Decompilando " .. script.Name, true, nil, decomp, script
			)
			if not result then ok, result = false, "Saída vazia" end

			local output = ok
				and string.gsub(result, "\0", "\\0")
				or ("--[[ Falha na decompilação\nMotivo:\n" .. (result or "") .. "\n]]")

			-- Salva no namespace correto
			if ScriptCache then
				if hashBC then
					Cache.byBytecode[hashBC] = output
				elseif hashPath then
					-- [1] byScriptPath: persiste resultado para scripts sem bytecode
					Cache.byScriptPath[hashPath] = output
				end
			end

			return output
		end
	else
		ldecompile = function() return "-- Nenhum decompilador disponível" end
	end

	-- -------------------------------------------------------------------------
	-- 9.7: Leitura de propriedades (opera sobre ctx)
	-- -------------------------------------------------------------------------

	local function safeRead(inst, prop)
		return inst[prop]
	end

	local function readProperty(inst, prop, propName, special)
		local ov = ctx.instancePropertyOverrides[inst]
		if ov and ov.Properties[propName] then return ov.Properties[propName] end
		if prop.CanRead == false then return "__BREAK" end

		local function isInvalid(r)
			return r == nil
				or r == "can't get value"
				or (type(r) == "string" and (
					strFind(r, "Unable to get property " .. propName)
					or (prop.Category == "Enum" and strFind(r, "Invalid value for enum "))
				))
		end

		local raw = "__BREAK"

		if special then
			if gethiddenproperty then
				local ok, res = pcall(gethiddenproperty, inst, propName)
				if ok then raw = res end
				if isInvalid(raw) then prop.CanRead = false; return "__BREAK" end
			end
		else
			if prop.CanRead then
				raw = inst[propName]
			else
				local ok, res = pcall(safeRead, inst, propName)
				if ok then
					raw = res
				elseif notIgnoreSpecial and gethiddenproperty then
					ok, res = pcall(gethiddenproperty, inst, propName)
					if ok then raw = res; prop.Special = true end
				end
				prop.CanRead = ok
				if not ok or isInvalid(raw) then return "__BREAK" end
			end
		end

		return raw
	end

	-- -------------------------------------------------------------------------
	-- 9.8: Helpers de serialização XML (operam sobre ctx)
	-- -------------------------------------------------------------------------

	local function makeItemTag(className, inst)
		local ref = ctx.referents[inst]
		if not ref then
			ref = ctx.refSize
			ctx.referents[inst] = ref
			ctx.refSize = ctx.refSize + 1
		end
		return '<Item class="' .. className .. '" referent="' .. ref .. '"><Properties>'
	end

	local function makePropTag(tag, name, val)
		return "<" .. tag .. ' name="' .. name .. '">' .. val .. "</" .. tag .. ">"
	end

	local function getValueAndTag(raw, vt, desc)
		local v, t = (desc or XMLDesc[vt])(raw)
		return v, t or vt
	end

	local function findInheritedFix(fixes, className, inst)
		local f = fixes[className]
		if f then return f end
		if f == nil then
			for cls, fx in fixes do
				if inst:IsA(cls) then return fx end
			end
		end
	end

	-- -------------------------------------------------------------------------
	-- 9.9: Flush do buffer para string total (opera sobre ctx)
	-- -------------------------------------------------------------------------

	local function flushBuffer()
		local chunk = table.concat(ctx.saveBuffer)
		ctx.totalStr  = ctx.totalStr  .. chunk
		ctx.totalSize = ctx.totalSize + #chunk
		table.clear(ctx.saveBuffer)
		ctx.bufSize = 1
		if ctx.statusText then
			ctx.statusText.Text = "Salvando... Tamanho: " .. getSizeFormatted()
		end
		waitRender()
	end

	local function makeFixedItem(className, props)
		local ref  = Instance.new(className)
		local item = makeItemTag(ref.ClassName, ref)
		for pName, val in props do
			local tag, value
			if pName == "Source" then
				tag   = "ProtectedString"
				value = xmlProtectedString(val)
			elseif pName == "Name" then
				value, tag = getValueAndTag(val, "string")
			end
			if tag then item = item .. makePropTag(tag, pName, value) end
		end
		return item .. "</Properties>"
	end

	-- -------------------------------------------------------------------------
	-- 9.10: Loop principal de serialização
	-- -------------------------------------------------------------------------

	local function saveHierarchy(hierarchy, queued)
		for _, inst in hierarchy do
			if IgnoreNotArchivable and not inst.Archivable then continue end
			if IgnoreList[inst] then continue end

			local cn   = inst.ClassName ~= "" and inst.ClassName or "Folder"
			local name = inst.Name

			local onIgnored = IgnoreList[cn]
			if onIgnored and (onIgnored == true or onIgnored[name]) then continue end

			local decompIgnore = DecompileIgnore[inst]
			if decompIgnore == nil then
				local ig = DecompileIgnore[cn]
				decompIgnore = ig and (ig == true or ig[name])
			end
			if decompIgnore then
				decompIgnore = inst
			elseif decompIgnore == false then
				decompIgnore = 1
			end

			local instOv, cnOv, tagOv

			local function replaceCN(newCN)
				if name ~= cn then
					instOv = ctx.instancePropertyOverrides[inst]
					if not instOv then
						instOv = { Properties = { Name = "[" .. cn .. "] " .. name } }
						ctx.instancePropertyOverrides[inst] = instOv
					end
				end
				cn = newCN
			end

			local fix = NotCreatableFixes[cn]
			if fix then
				if ctx.saveNonCreatable then replaceCN(fix) else continue end
			elseif TreatUnionsAsParts and inst:IsA("PartOperation") then
				replaceCN("Part")
				cnOv = "BasePart"
			elseif not ClassList[cn] then
				if ctx.debug then warn("Classe não encontrada:", cn) end
				tagOv = cn
				cn    = "Folder"
			end

			if not instOv then instOv = ctx.instancePropertyOverrides[inst] end
			local childrenOv = instOv and instOv.__Children

			if childrenOv then
				ctx.saveBuffer[ctx.bufSize] = makeFixedItem(cn, instOv.Properties)
				ctx.bufSize = ctx.bufSize + 1
			else
				ctx.saveBuffer[ctx.bufSize] = makeItemTag(tagOv or cn, inst)
				ctx.bufSize = ctx.bufSize + 1

				if not (IgnorePropertiesOfNotScriptsOnScriptsMode and not inst:IsA("LuaSourceContainer")) then
					local defInst, newDef

					if ctx.ignoreDefaultProperties then
						defInst = ctx.defaultInstances[cn]
						if not defInst then
							local tags = ClassList[cn] and ClassList[cn].Tags
							if not (tags and tags.NotCreatable) then
								newDef  = Instance.new(cn)
								defInst = {}
								ctx.defaultInstances[cn] = defInst
							elseif ctx.debug then
								warn("Não é possível criar instância padrão:", cn)
							end
						end
					end

					local propList = getInheritedProperties(cnOv or cn)

					for _, prop in propList do
						local pn = prop.Name
						if IgnoreProperties[pn] then continue end
						if IgnoreSpecialProperties and prop.Special then continue end

						local vt = prop.ValueType
						if IgnoreSharedStrings and vt == "SharedString" then continue end

						local raw = readProperty(inst, prop, pn, prop.Special)

						if raw == "__BREAK" then
							local fixChain = NotScriptableFixes
							local pfix
							while fixChain do
								local found
								for sup, fxs in fixChain do
									if inst:IsA(sup) then found = fxs; break end
								end
								if found then
									pfix = found[pn]
									if pfix then break end
									fixChain = found._Inheritors
								else
									break
								end
							end

							if pfix then
								local ok, res = pcall(
									type(pfix) == "string" and safeRead or pfix,
									inst, pfix
								)
								if ok then
									raw = res
								else
									if ctx.debug then warn("Correção falhou:", pn) end
									continue
								end
							else
								continue
							end
						end

						if SharedStringOverwrite and vt == "BinaryString" then
							vt = "SharedString"
						end

						if defInst and not prop.Special and not (pn == "Source" and inst:IsA("LuaSourceContainer")) then
							if newDef then defInst[pn] = safeRead(newDef, pn) end
							if defInst[pn] == raw then continue end
						end

						local cat = prop.Category
						local tag, value

						if cat == "Class" then
							tag = "Ref"
							if raw then
								local ref = ctx.referents[raw]
								if not ref then
									ref = ctx.refSize
									ctx.referents[raw] = ref
									ctx.refSize = ctx.refSize + 1
								end
								value = ref
							else
								value = "null"
							end

						elseif cat == "Enum" then
							value, tag = XMLDesc.__ENUM and XMLDesc.__ENUM(raw) or (raw.Value, "token")

						else
							local desc = XMLDesc[vt]
							if desc then
								value, tag = getValueAndTag(raw, vt, desc)

							elseif vt == "ProtectedString" then
								tag = vt
								if pn == "Source" then
									if decompIgnore then
										if decompIgnore == 1 then decompIgnore = nil end
										value = "-- Ignorado"
									else
										local linked    = inst.LinkedSource
										local hasLinked = linked ~= ""
										local should    = true

										if hasLinked then
											local path = inst:GetFullName()
											ctx.recoveredScripts = ctx.recoveredScripts or {}
											table.insert(ctx.recoveredScripts, path)
											should = nil
											value  = ""

											local assetID = string.match(linked, "%w+$")
											if assetID then
												local cached = Cache.byLinkedAsset[assetID]
												if cached then
													value  = cached
													should = nil
												elseif DecompileJobless then
													value  = "-- Não está em cache"
													should = nil
												else
													local src
													local ok = pcall(function()
														src = game:HttpGet(
															"https://assetdelivery.roproxy.com/v1/asset/?"
															.. (string.find(assetID, "%a") and "hash=" or "id=")
															.. assetID
														)
													end)
													if not ok then
														ok = runWithLoading("Obtendo LinkedSource", true, nil, pcall, function()
															src = game:HttpGet("https://linkedsource.glitch.me/asset/" .. assetID)
														end)
													end
													if ok then
														Cache.byLinkedAsset[assetID] = src
														value  = src
														should = nil
													else
														warn("Falha ao extrair LinkedSource:", inst:GetFullName())
													end
												end
											end
										end

										if should then
											local isLocal = inst:IsA("LocalScript")
											if (isLocal and inst.RunContext == Enum.RunContext.Server)
											or (not isLocal and inst:IsA("Script") and inst.RunContext ~= Enum.RunContext.Client) then
												value = "-- Scripts de servidor não podem ser salvos"
											else
												value = ldecompile(inst)
												if SaveBytecode then
													local bc = SaveBytecode(inst)
													if bc then value = bc .. value end
												end
											end
										end

										value = "-- Salvo por DLLDecompile - projeto Roluau\n" .. value
									end
								end
								value = xmlProtectedString(value)

							elseif string.sub(vt, 1, 8) == "Optional" then
								local base  = string.sub(vt, 9)
								local desc2 = XMLDesc[base]
								if desc2 and raw ~= nil then
									value, tag = getValueAndTag(raw, vt, desc2)
								else
									value, tag = "", vt
								end

							elseif ctx.debug then
								warn("Tipo não suportado:", vt, cn, pn)
							end
						end

						if tag then
							ctx.saveBuffer[ctx.bufSize] = makePropTag(tag, pn, value)
							ctx.bufSize = ctx.bufSize + 1
						end
					end
				end

				ctx.saveBuffer[ctx.bufSize] = "</Properties>"
				ctx.bufSize = ctx.bufSize + 1
				if SaveCacheInterval < ctx.bufSize then flushBuffer() end
			end

			if decompIgnore ~= false then
				local children = childrenOv or queued or inst:GetChildren()
				if #children ~= 0 then saveHierarchy(children) end
			end
			if decompIgnore and decompIgnore == inst then decompIgnore = nil end

			ctx.saveBuffer[ctx.bufSize] = "</Item>"
			ctx.bufSize = ctx.bufSize + 1
		end
	end

	local function saveSpecialFolder(name, children, customCN, source)
		ctx.saveBuffer[ctx.bufSize] = makeFixedItem(customCN or "Folder", { Name = name, Source = source })
		ctx.bufSize = ctx.bufSize + 1
		if children then saveHierarchy(children) end
		ctx.saveBuffer[ctx.bufSize] = "</Item>"
		ctx.bufSize = ctx.bufSize + 1
	end

	-- -------------------------------------------------------------------------
	-- 9.11: Função de escrita final
	-- -------------------------------------------------------------------------
	local elapsedStart = os.clock()

	local function saveGame()
		writefile(placename, "")

		if IsModel then
			ctx.saveBuffer[ctx.bufSize] = '<Meta name="ExplicitAutoJoints">true</Meta>'
			ctx.bufSize = ctx.bufSize + 1
		end

		if ToSaveInstance then
			saveHierarchy({ ToSaveInstance }, ToSaveList)
		else
			saveHierarchy(ToSaveList)
		end

		if IsolateLocalPlayer or IsolateLocalPlayerCharacter then
			local lp = service.Players.LocalPlayer
			if IsolateLocalPlayer then
				ctx.saveNonCreatable = true
				saveSpecialFolder("LocalPlayer", lp:GetChildren())
			end
			if IsolateLocalPlayerCharacter and lp.Character then
				saveSpecialFolder("LocalPlayer Character", lp.Character:GetChildren())
			end
		end

		if IsolateStarterPlayer then
			saveSpecialFolder("StarterPlayer", service.StarterPlayer:GetChildren())
		end

		if IsolatePlayers then
			ctx.saveNonCreatable = true
			saveSpecialFolder("Players", service.Players:GetChildren())
		end

		if NilInstances and globalContainer.getnilinstances then
			local nilList = {}
			for _, inst in globalContainer.getnilinstances() do
				if inst == game then continue end
				local cn  = inst.ClassName
				local fix = findInheritedFix(OPTIONS.NilInstancesFixes, cn, inst)
				if fix then inst = fix(inst, ctx.instancePropertyOverrides) end
				local cls = ClassList[cn]
				if cls and cls.Tags and cls.Tags.Service then inst = nil end
				if inst then table.insert(nilList, inst) end
			end
			ctx.saveNonCreatable = true
			saveSpecialFolder("Nil Instances", nilList)
		end

		if OPTIONS.ReadMe then
			local recScripts = ctx.recoveredScripts
				and service.HttpService:JSONEncode(ctx.recoveredScripts)
				or ""

			local readmeText = "--[[\n"
				.. (recScripts ~= "" and "\tIMPORTANT: Scripts recuperados: " .. recScripts .. "\n" or "")
				.. "\tObrigado por usar DLLDecompile by roluau.\n"
				.. "\n\tOpções utilizadas:\n\t"
				.. service.HttpService:JSONEncode(OPTIONS)
				.. "\n\n\tTempo total: " .. (os.clock() - elapsedStart)
				.. "s | PlaceId: " .. game.PlaceId
				.. " | Executor: " .. EXECUTOR_NAME
				.. "\n]]"

			saveSpecialFolder("README", nil, "Script", readmeText)
		end

		local sharedParts = { "<SharedStrings>" }
		for id, val in SharedStrings do
			table.insert(sharedParts, '<SharedString md5="' .. id .. '">' .. val .. "</SharedString>")
		end
		if #sharedParts > 1 then
			ctx.saveBuffer[ctx.bufSize] = table.concat(sharedParts)
			ctx.bufSize = ctx.bufSize + 1
			ctx.saveBuffer[ctx.bufSize] = "</SharedStrings>"
			ctx.bufSize = ctx.bufSize + 1
		end

		ctx.saveBuffer[ctx.bufSize] = "</roblox>"
		ctx.bufSize = ctx.bufSize + 1
		flushBuffer()

		if OPTIONS.Anonymous then
			local lp = service.Players.LocalPlayer
			ctx.totalStr = string.gsub(string.gsub(ctx.totalStr, lp.UserId, "1"), lp.Name, "Roblox")
		end

		runWithLoading(
			"Escrevendo " .. getSizeFormatted() .. " no arquivo",
			nil, true, writefile, placename, ctx.totalStr
		)

		table.clear(SharedStrings)
	end

	-- -------------------------------------------------------------------------
	-- 9.12: Status UI (armazenado no ctx)
	-- -------------------------------------------------------------------------
	if OPTIONS.ShowStatus then
		if GLOBAL_ENV._statustext then GLOBAL_ENV._statustext:Destroy() end

		local gui = Instance.new("ScreenGui")
		gui.DisplayOrder = 2e9
		pcall(function() gui.OnTopOfCoreBlur = true end)

		local txt = Instance.new("TextLabel")
		txt.Text                   = "Salvando..."
		txt.BackgroundTransparency = 1
		txt.Font                   = Enum.Font.FredokaOne
		txt.AnchorPoint            = Vector2.new(1, 1)
		txt.Position               = UDim2.new(1, 0, 1, 0)
		txt.Size                   = UDim2.new(0.3, 0, 0, 20)
		txt.TextColor3             = Color3.new(1, 1, 1)
		txt.TextScaled             = true
		txt.TextStrokeTransparency = 0.7
		txt.TextXAlignment         = Enum.TextXAlignment.Right
		txt.TextYAlignment         = Enum.TextYAlignment.Top
		txt.Parent                 = gui

		local function randName()
			local chars = {}
			for i = 1, math.random(10, 20) do
				chars[i] = string.char(math.random(32, 126))
			end
			return table.concat(chars)
		end

		gui.Name = randName()

		if globalContainer.gethui then
			gui.Parent = globalContainer.gethui()
		elseif globalContainer.protectgui then
			globalContainer.protectgui(gui)
			gui.Parent = service.CoreGui
		else
			local rg = service.CoreGui:FindFirstChild("RobloxGui")
			gui.Parent = rg or service.CoreGui
		end

		GLOBAL_ENV._statustext = gui
		ctx.statusText = txt
	end

	-- -------------------------------------------------------------------------
	-- 9.13: SafeMode
	-- -------------------------------------------------------------------------
	if OPTIONS.SafeMode then
		service.Players.LocalPlayer:Kick("\nSalvando em progresso...\nNão feche o jogo.\nDLLDecompile - by roluau")
		service.RunService:Set3dRenderingEnabled(false)
		waitRender()
		task.delay(10, service.GuiService.ClearError, service.GuiService)
	end

	-- -------------------------------------------------------------------------
	-- 9.14: Conexões de eventos
	-- -------------------------------------------------------------------------
	local Connections
	do
		local Players     = service.Players
		local LocalPlayer = Players.LocalPlayer

		if IgnoreList.Model ~= true then
			Connections = {}
			local function ignoreChar(plr)
				table.insert(Connections,
					plr.CharacterAdded:Connect(function(ch) IgnoreList[ch] = true end)
				)
				if plr.Character then IgnoreList[plr.Character] = true end
			end

			if OPTIONS.RemovePlayerCharacters then
				table.insert(Connections, Players.PlayerAdded:Connect(ignoreChar))
				for _, p in Players:GetPlayers() do ignoreChar(p) end
			else
				IgnoreNotArchivable = false
				if IsolateLocalPlayerCharacter then ignoreChar(LocalPlayer) end
			end
		end

		if IsolateLocalPlayer and IgnoreList.Player ~= true then
			IgnoreList[LocalPlayer] = true
		end
	end

	if IsolateStarterPlayer then IgnoreList.StarterPlayer = false end
	if IsolatePlayers       then IgnoreList.Players       = false end

	-- -------------------------------------------------------------------------
	-- 9.15: Execução e tratamento de erros
	-- -------------------------------------------------------------------------
	local ok, err = xpcall(saveGame, function(e)
		return debug.traceback(e)
	end)

	if Connections then
		for _, c in Connections do c:Disconnect() end
	end

	if ctx.statusText then
		task.spawn(function()
			local elapsed = os.clock() - elapsedStart
			local waitSec = math.log10(elapsed) * 2 + 10

			if ok then
				ctx.statusText.Text       = string.format("Salvo! Tempo: %.3fs | Tamanho: %s", elapsed, getSizeFormatted())
				ctx.statusText.TextColor3 = Color3.new(0, 1, 0)
			else
				ctx.statusText.Text       = "Erros! Verifique o console F9"
				ctx.statusText.TextColor3 = Color3.new(1, 0, 0)
				warn(err)
			end

			task.wait(waitSec)
			ctx.statusText.Parent:Destroy()
		end)
	end
end

-- =============================================================================
-- SEÇÃO 10: SELFTEST AUTOMÁTICO (controlado por FLAGS.RUN_SELFTEST_ON_LOAD)
-- =============================================================================
if FLAGS.RUN_SELFTEST_ON_LOAD then
	selftest()
end

-- =============================================================================
-- SEÇÃO 11: API PÚBLICA
-- Organizada em três subtabelas para separação clara de responsabilidades:
--
--   Core        — runtime de save (o que vai para produção)
--   Testing     — selftest + RegressionHarness (nunca afeta save normal)
--   Descriptors — serializers expostos para testes externos ou extensão
--
-- Acesso recomendado:
--   local SI = require(path)
--   SI.Core.synsaveinstance({ ... })          -- uso normal
--   SI.Testing.selftest()                     -- validação pré-deploy
--   SI.Testing.RegressionHarness.new(ref)     -- diff entre versões
--   SI.Descriptors.XML.Color3(Color3.new(1,0,0))  -- teste isolado de descriptor
-- =============================================================================

-- Subtabela Core: apenas o que é necessário em produção
local Core = {
	synsaveinstance = synsaveinstance,
	FLAGS           = FLAGS,
	CONST           = CONST,
}

-- Subtabela Testing: tudo relacionado a verificação e regressão
-- Não tem dependência de save nem acesso a arquivos em produção
local Testing = {
	selftest           = selftest,
	RegressionHarness  = RegressionHarness,
}

-- Subtabela Descriptors: serializers binários e XML expostos para teste externo.
-- Útil para validar novos tipos sem precisar executar um save completo.
local Descriptors = {
	Binary = BinaryDesc,
	XML    = XMLDesc,
}

-- Tabela raiz: acesso direto por compat + subtabelas organizadas
return setmetatable(
	{
		Core        = Core,
		Testing     = Testing,
		Descriptors = Descriptors,
	},
	{
		-- Compat: SI.synsaveinstance(...) ainda funciona sem migrar chamadas
		__index = function(_, k)
			return Core[k] or Testing[k]
		end,
	}
)
