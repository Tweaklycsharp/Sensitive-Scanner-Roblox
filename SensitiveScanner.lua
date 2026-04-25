-- ============================================================
--  SensitiveScanner — Plugin Roblox Studio v1.1.0
--  Patterns stricts — zéro faux positif
-- ============================================================

local PluginName = "SensitiveScanner"
local VERSION    = "1.1.0"

-- ── Patterns stricts ────────────────────────────────────────
local PATTERNS = {

	-- ① Webhook Discord — URL complète
	{
		label = "Webhook Discord",
		color = Color3.fromRGB(255, 80, 80),
		icon  = "🔴",
		patterns = {
			"https://discord[a-z%.]*%.com/api/webhooks/%d+/[%w%-_]+",
			"https://discordapp%.com/api/webhooks/%d+/[%w%-_]+",
			"https://ptb%.discord%.com/api/webhooks/%d+/[%w%-_]+",
			"https://canary%.discord%.com/api/webhooks/%d+/[%w%-_]+",
		},
	},

	-- ② Token Bot Discord — format MTxxxxxxx.Gxxxxx.xxxxxxx
	--    Commence obligatoirement par MT, Nj, OD, MjY, etc.
	--    3 segments base64 séparés par des points, longueur réaliste
	{
		label = "Token Bot Discord",
		color = Color3.fromRGB(255, 165, 0),
		icon  = "🟠",
		patterns = {
			-- segment1 (≥20 chars) . segment2 (5-8 chars) . segment3 (≥25 chars)
			"[MNO][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=]%.[A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=]%.[A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=][A-Za-z0-9%-_+/=]",
		},
	},

	-- ③ ID Discord snowflake dans une string (17-19 chiffres)
	--    Précédé de = ou , ou ( pour éviter les gros nombres aléatoires
	{
		label = "ID Discord (snowflake)",
		color = Color3.fromRGB(114, 137, 218),
		icon  = "🔵",
		patterns = {
			"[=,%(]%s*['\"]%d%d%d%d%d%d%d%d%d%d%d%d%d%d%d%d%d[%d]?[%d]?['\"]",
		},
	},

	-- ④ Clé API / Secret / Password — valeur hardcodée non vide
	{
		label = "Clé API / Secret hardcodé",
		color = Color3.fromRGB(255, 220, 50),
		icon  = "🟡",
		patterns = {
			"[Aa][Pp][Ii][_%-]?[Kk][Ee][Yy]%s*=%s*['\"][^'\"%-][^'\"]+['\"]",
			"[Ss][Ee][Cc][Rr][Ee][Tt]%s*=%s*['\"][^'\"%-][^'\"]+['\"]",
			"[Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]%s*=%s*['\"][^'\"%-][^'\"]+['\"]",
			"[Tt][Oo][Kk][Ee][Nn]%s*=%s*['\"][^'\"%-][^'\"]+['\"]",
			"[Aa]uthorization%s*[=:]+%s*['\"][^'\"]+['\"]",
		},
	},

	-- ⑤ Panel Admin — mots-clés spécifiques aux frameworks connus
	{
		label = "Panel Admin suspect",
		color = Color3.fromRGB(200, 50, 200),
		icon  = "🟣",
		patterns = {
			"[Aa]donis[Aa]dmin",
			"[Kk]ohls[Aa]dmin",
			"[Hh][Dd][_%-]?[Aa]dmin",
			"[Ii]nfinite[Yy]ield",
			"[Aa]dmin[Kk]ey%s*=%s*['\"][^'\"]+['\"]",
		},
	},

	-- ⑥ HttpService vers URL externe avec domaine hardcodé
	{
		label = "URL externe suspecte",
		color = Color3.fromRGB(180, 100, 255),
		icon  = "⚪",
		patterns = {
			"HttpService%s*:%s*[PG][oe][st][tA]s?y?n?c?%s*%(['\"]https?://[^'\"]+['\"]",
			"pastebin%.com/raw/",
			"raw%.githubusercontent%.com/",
		},
	},
}

-- ── Ignorer les commentaires Lua ─────────────────────────────
local function isComment(line)
	return line:match("^%s*%-%-") ~= nil
end

-- ── Tous les scripts du projet ───────────────────────────────
local function getAllScripts()
	local list = {}
	local function rec(obj)
		for _, c in ipairs(obj:GetChildren()) do
			if c:IsA("LuaSourceContainer") then table.insert(list, c) end
			rec(c)
		end
	end
	rec(game)
	return list
end

-- ── Chemin complet ───────────────────────────────────────────
local function getPath(obj)
	local parts, cur = {}, obj
	while cur and cur ~= game do
		table.insert(parts, 1, cur.Name)
		cur = cur.Parent
	end
	return "game." .. table.concat(parts, ".")
end

-- ── Scanner ──────────────────────────────────────────────────
local function scan()
	local results, seen, scripts = {}, {}, getAllScripts()

	for _, script in ipairs(scripts) do
		local ok, source = pcall(function() return script.Source end)
		if ok and source and #source > 0 then
			local path, lineN = getPath(script), 0
			for lineText in (source .. "\n"):gmatch("([^\n]*)\n") do
				lineN = lineN + 1
				if not isComment(lineText) and #lineText:gsub("%s","") > 0 then
					for _, cat in ipairs(PATTERNS) do
						for _, pat in ipairs(cat.patterns) do
							if lineText:match(pat) then
								local key = path .. "|" .. lineN .. "|" .. cat.label
								if not seen[key] then
									seen[key] = true
									table.insert(results, {
										path   = path,  line    = lineN,
										content= lineText:gsub("^%s+",""),
										label  = cat.label, color = cat.color,
										icon   = cat.icon,  script= script,
									})
								end
								break
							end
						end
					end
				end
			end
		end
	end

	table.sort(results, function(a,b)
		if a.label == b.label then return a.path < b.path end
		return a.label < b.label
	end)
	return results, #scripts
end

-- ════════════════════════════════════════════════════════════
--  UI
-- ════════════════════════════════════════════════════════════
local toolbar = plugin:CreateToolbar(PluginName)
local button  = toolbar:CreateButton("SensitiveScanner","Scanner les credentials","rbxassetid://10734934248")

local widget = plugin:CreateDockWidgetPluginGui(PluginName,
	DockWidgetPluginGuiInfo.new(Enum.InitialDockState.Right,true,false,430,620,300,400))
widget.Title   = "🔍 SensitiveScanner v"..VERSION
widget.Enabled = false

local root = Instance.new("Frame")
root.Size,root.BackgroundColor3,root.BorderSizePixel = UDim2.new(1,0,1,0),Color3.fromRGB(18,18,24),0
root.Parent = widget
local p=Instance.new("UIPadding",root)
p.PaddingTop,p.PaddingLeft,p.PaddingRight,p.PaddingBottom=UDim.new(0,10),UDim.new(0,10),UDim.new(0,10),UDim.new(0,10)

local function mkLabel(txt,font,size,col,pos,sz,parent)
	local t=Instance.new("TextLabel")
	t.Text,t.Font,t.TextSize,t.TextColor3=txt,font,size,col
	t.Size,t.Position=sz,pos
	t.BackgroundTransparency,t.BorderSizePixel=1,0
	t.TextXAlignment=Enum.TextXAlignment.Left
	t.Parent=parent or root
	return t
end

mkLabel("🔐 Sensitive Credentials Scanner",Enum.Font.GothamBold,15,Color3.fromRGB(220,220,240),UDim2.new(0,0,0,0),UDim2.new(1,0,0,28))
mkLabel("Webhooks · IDs Discord · Tokens · Admin · Clés API",Enum.Font.Gotham,10,Color3.fromRGB(110,110,150),UDim2.new(0,0,0,30),UDim2.new(1,0,0,16))

local scanBtn=Instance.new("TextButton")
scanBtn.Size,scanBtn.Position=UDim2.new(1,0,0,34),UDim2.new(0,0,0,52)
scanBtn.BackgroundColor3,scanBtn.TextColor3=Color3.fromRGB(88,101,242),Color3.fromRGB(255,255,255)
scanBtn.Font,scanBtn.TextSize,scanBtn.Text=Enum.Font.GothamBold,13,"▶  Lancer le scan"
scanBtn.BorderSizePixel,scanBtn.AutoButtonColor=0,false
scanBtn.Parent=root
Instance.new("UICorner",scanBtn).CornerRadius=UDim.new(0,6)
scanBtn.MouseEnter:Connect(function() scanBtn.BackgroundColor3=Color3.fromRGB(71,82,196) end)
scanBtn.MouseLeave:Connect(function() scanBtn.BackgroundColor3=Color3.fromRGB(88,101,242) end)

local counter=mkLabel("Aucun scan effectué.",Enum.Font.Gotham,10,Color3.fromRGB(150,150,185),UDim2.new(0,0,0,92),UDim2.new(1,0,0,18))

local sepLine=Instance.new("Frame",root)
sepLine.Size,sepLine.Position=UDim2.new(1,0,0,1),UDim2.new(0,0,0,114)
sepLine.BackgroundColor3,sepLine.BorderSizePixel=Color3.fromRGB(42,42,62),0

local scroll=Instance.new("ScrollingFrame",root)
scroll.Size,scroll.Position=UDim2.new(1,0,1,-118),UDim2.new(0,0,0,118)
scroll.BackgroundTransparency,scroll.BorderSizePixel=1,0
scroll.ScrollBarThickness,scroll.ScrollBarImageColor3=4,Color3.fromRGB(88,101,242)
scroll.AutomaticCanvasSize,scroll.CanvasSize=Enum.AutomaticSize.Y,UDim2.new(0,0,0,0)
local ll=Instance.new("UIListLayout",scroll)
ll.SortOrder,ll.Padding=Enum.SortOrder.LayoutOrder,UDim.new(0,5)

local function makeCard(r,order)
	local card=Instance.new("Frame",scroll)
	card.Size,card.AutomaticSize=UDim2.new(1,-6,0,0),Enum.AutomaticSize.Y
	card.BackgroundColor3,card.BorderSizePixel,card.LayoutOrder=Color3.fromRGB(24,24,34),0,order
	Instance.new("UICorner",card).CornerRadius=UDim.new(0,5)

	local bar=Instance.new("Frame",card)
	bar.Size,bar.BackgroundColor3,bar.BorderSizePixel=UDim2.new(0,3,1,0),r.color,0
	Instance.new("UICorner",bar).CornerRadius=UDim.new(0,3)

	local inner=Instance.new("Frame",card)
	inner.Size,inner.Position=UDim2.new(1,-14,1,0),UDim2.new(0,12,0,0)
	inner.BackgroundTransparency,inner.AutomaticSize=1,Enum.AutomaticSize.Y
	local ip=Instance.new("UIPadding",inner)
	ip.PaddingTop,ip.PaddingBottom=UDim.new(0,6),UDim.new(0,6)
	local il=Instance.new("UIListLayout",inner)
	il.SortOrder,il.Padding=Enum.SortOrder.LayoutOrder,UDim.new(0,2)

	local function row(txt,font,sz,col,lo)
		local t=Instance.new("TextLabel",inner)
		t.Size,t.BackgroundTransparency=UDim2.new(1,0,0,13),1
		t.TextColor3,t.Font,t.TextSize=col,font,sz
		t.TextXAlignment,t.TextTruncate=Enum.TextXAlignment.Left,Enum.TextTruncate.AtEnd
		t.Text,t.LayoutOrder=txt,lo
	end

	row(r.icon.."  "..r.label,                         Enum.Font.GothamBold,11,r.color,                    1)
	row("📁 "..r.path,                                  Enum.Font.Gotham,    10,Color3.fromRGB(145,145,185),2)
	row("ligne "..r.line,                               Enum.Font.Gotham,    10,Color3.fromRGB(100,100,140),3)
	row(r.content:sub(1,88)..(#r.content>88 and "…"or""),Enum.Font.Code,    10,Color3.fromRGB(195,195,210),4)

	local btn=Instance.new("TextButton",inner)
	btn.Size,btn.BackgroundColor3=UDim2.new(0,155,0,20),Color3.fromRGB(36,36,52)
	btn.TextColor3,btn.Font,btn.TextSize=Color3.fromRGB(165,165,210),Enum.Font.Gotham,10
	btn.Text,btn.BorderSizePixel,btn.AutoButtonColor="→ Ouvrir le script",0,false
	btn.LayoutOrder=5
	Instance.new("UICorner",btn).CornerRadius=UDim.new(0,4)
	btn.MouseButton1Click:Connect(function()
		game:GetService("Selection"):Set({r.script})
		plugin:OpenScript(r.script,r.line)
	end)
	btn.MouseEnter:Connect(function() btn.BackgroundColor3=Color3.fromRGB(52,52,76) end)
	btn.MouseLeave:Connect(function() btn.BackgroundColor3=Color3.fromRGB(36,36,52) end)
end

local function clearScroll()
	for _,c in ipairs(scroll:GetChildren()) do
		if c:IsA("Frame") then c:Destroy() end
	end
end

scanBtn.MouseButton1Click:Connect(function()
	scanBtn.Text,scanBtn.BackgroundColor3="⏳ Scan en cours…",Color3.fromRGB(55,65,155)
	counter.Text="Analyse en cours…"
	clearScroll()
	task.defer(function()
		local res,total=scan()
		clearScroll()
		if #res==0 then
			counter.Text="✅ Rien trouvé — "..total.." scripts analysés"
			local ok=Instance.new("TextLabel",scroll)
			ok.Size,ok.BackgroundTransparency=UDim2.new(1,0,0,40),1
			ok.TextColor3,ok.Font,ok.TextSize=Color3.fromRGB(100,210,130),Enum.Font.GothamBold,13
			ok.Text="✅ Projet clean — aucun credential détecté"
		else
			counter.Text="⚠️  "..#res.." occurrence(s) — "..total.." scripts analysés"
			for i,r in ipairs(res) do makeCard(r,i) end
		end
		scanBtn.Text,scanBtn.BackgroundColor3="▶  Relancer le scan",Color3.fromRGB(88,101,242)
	end)
end)

button.Click:Connect(function() widget.Enabled=not widget.Enabled end)
widget:GetPropertyChangedSignal("Enabled"):Connect(function() button:SetActive(widget.Enabled) end)

print("[SensitiveScanner] v"..VERSION.." chargé")
