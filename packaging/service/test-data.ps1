# Run only against a disposable copy. No installer, task, firewall or real service is invoked.
# powershell -NoProfile -File packaging\service\test-data.ps1 -FixtureRoot <existing scratch directory>
# An unelevated runner can separately check the refusal path with -Mode unelevated.
param(
  [Parameter(Mandatory=$true)][string]$FixtureRoot,
  [ValidateSet('elevated', 'unelevated', 'paths')][string]$Mode = 'elevated'
)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$elevated = ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$source = Join-Path $PSScriptRoot 'garrett-service.ps1'
$tokens = $null; $parseErrors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
foreach ($functionName in @('Get-Setting', 'Set-Setting')) {
  $definition = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $functionName }, $true)
  if (-not $definition) { throw 'A production settings function is missing.' }
  . ([scriptblock]::Create($definition.Extent.Text))
}
if ($Mode -ne 'paths') {
  $definition = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Protect-ServiceData' }, $true)
  if (-not $definition) { throw 'The production service-data protection helper is missing.' }
  . ([scriptblock]::Create($definition.Extent.Text))
}
$parent = (Resolve-Path -LiteralPath $FixtureRoot).Path
# Keep the full random identifier while leaving room for all 34 depth-control levels on WinPS 5.1.
$scratch = Join-Path $parent ('gsd-' + [Guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $scratch) { throw 'The exclusive test path already exists.' }
New-Item -ItemType Directory -Path $scratch | Out-Null
$checks = New-Object 'Collections.Generic.List[string]'

function Assert-True([bool]$value, [string]$message) {
  if (-not $value) { throw $message }
}
function Assert-Private([string]$path, [bool]$directory) {
  $acl = Get-Acl -LiteralPath $path
  Assert-True ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-544') 'The object must be owned by Administrators.'
  Assert-True $acl.AreAccessRulesProtected 'The complete DACL must be protected from inheritance.'
  $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
  Assert-True ($rules.Count -eq 3) 'Only the three intended principals may have access.'
  $expected = @{ 'S-1-5-18' = 0x1f01ff; 'S-1-5-32-544' = 0x1f01ff; 'S-1-5-19' = 0x1301bf }
  foreach ($rule in $rules) {
    $sid = $rule.IdentityReference.Value
    Assert-True ($expected.ContainsKey($sid)) 'An unexpected access principal survived.'
    Assert-True ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow) 'The intended policy must be explicit allows.'
    Assert-True (-not $rule.IsInherited) 'The replacement grants must be explicit.'
    Assert-True ([int]$rule.FileSystemRights -eq $expected[$sid]) 'The access mask does not match the intended policy.'
    $inherit = if ($directory) { 3 } else { 0 }
    Assert-True ([int]$rule.InheritanceFlags -eq $inherit) 'The inheritance flags must match the object type.'
    Assert-True ([int]$rule.PropagationFlags -eq 0) 'The grants must apply to the object itself.'
  }
}
function New-LegacyDirectory([string]$name) {
  $path = Join-Path $scratch $name
  New-Item -ItemType Directory -Path $path | Out-Null
  $acl = New-Object Security.AccessControl.DirectorySecurity
  $acl.SetSecurityDescriptorSddlForm(('O:' + $identity.User.Value + 'D:P(A;OICI;FA;;;' + $identity.User.Value + ')(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;WD)'))
  Set-Acl -LiteralPath $path -AclObject $acl
  return $path
}
function Assert-Refused([scriptblock]$action, [string]$reason) {
  $refused = $false
  try { $guard = & $action; if ($guard -is [IDisposable]) { $guard.Dispose() } } catch { $refused = $true }
  Assert-True $refused $reason
}
function Assert-SettingsPaths {
  $ordinary = Join-Path $scratch 'ordinary'
  $literal = Join-Path $scratch 'literal[1]'
  $sibling = Join-Path $scratch 'literal1'
  foreach ($folder in @($ordinary, $literal, $sibling)) { [void][IO.Directory]::CreateDirectory($folder) }
  $conf = Join-Path $ordinary 'service.conf'
  Set-Content -LiteralPath $conf -Value @('# synthetic fixture', 'PORT=1000', 'MARKER=ordinary')
  $ordinaryRead = (Get-Setting 'MARKER') -eq 'ordinary'
  Set-Setting 'PORT' '2000'
  Set-Setting 'ADDRESS' 'sentinel.example.internal'
  $ordinaryLines = @(Get-Content -LiteralPath $conf)
  $ordinaryWrite = $ordinaryLines -contains 'PORT=2000' -and $ordinaryLines -contains 'MARKER=ordinary' -and $ordinaryLines -contains '# synthetic fixture' -and $ordinaryLines -contains 'ADDRESS=sentinel.example.internal'
  $conf = Join-Path $literal 'service.conf'
  $siblingConf = Join-Path $sibling 'service.conf'
  Set-Content -LiteralPath $conf -Value @('# synthetic fixture', 'PORT=3000', 'MARKER=literal-target')
  Set-Content -LiteralPath $siblingConf -Value @('PORT=4000', 'MARKER=literal-sibling')
  $siblingBefore = Get-Content -Raw -LiteralPath $siblingConf
  $literalRead = (Get-Setting 'MARKER') -eq 'literal-target'
  Set-Setting 'PORT' '5000'
  $literalWrite = @(Get-Content -LiteralPath $conf) -contains 'PORT=5000'
  $siblingUnchanged = (Get-Content -Raw -LiteralPath $siblingConf) -eq $siblingBefore
  [pscustomobject]@{
    settings_path_control = $true
    ordinary_reader_writer_passed = $ordinaryRead -and $ordinaryWrite
    bracket_reader_used_literal_target = $literalRead
    bracket_writer_used_literal_target = $literalWrite
    wildcard_sibling_unchanged = $siblingUnchanged
    live_service_or_credentials_used = $false
  } | ConvertTo-Json
  Assert-True ($ordinaryRead -and $ordinaryWrite) 'The ordinary settings reader/writer control must pass.'
  Assert-True ($literalRead -and $literalWrite -and $siblingUnchanged) 'The production reader/writer must use the literal bracket path and leave its wildcard sibling unchanged.'
  $checks.Add('actual settings functions read and write ordinary and bracket paths without changing a wildcard sibling')
}
function Assert-PathContracts {
  $binding = [Reflection.BindingFlags]'NonPublic,Static'
  $absolute = [Garrett.ServiceDataAccess].GetMethod('AbsolutePath', $binding)
  $leaf = [Garrett.ServiceDataAccess].GetMethod('PrivateLeaf', $binding)
  Assert-True ($null -ne $absolute -and $null -ne $leaf) 'The production validation methods must exist.'
  $valid = Join-Path $scratch 'path-contract'
  Assert-True ($absolute.Invoke($null, [object[]]@([string]$valid)) -eq [IO.Path]::GetFullPath($valid)) 'An ordinary absolute local path must remain valid.'
  foreach ($path in @('C:relative', '\root-relative', 'relative', '\\server\share\data', '\\?\C:\data', '\\.\C:\data', 'C:\data:stream')) {
    Assert-Refused { $absolute.Invoke($null, [object[]]@([string]$path)) } 'The production contract must refuse drive-relative, UNC, device and alternate-stream paths.'
  }
  foreach ($name in @('.', '..', '..\outside', '../outside', 'file:stream')) {
    Assert-True (-not [bool]$leaf.Invoke($null, [object[]]@([string]$name))) 'The production leaf contract must refuse dot segments, traversal and alternate streams.'
  }
  Assert-True ([bool]$leaf.Invoke($null, @('..outside'))) 'A harmless leaf beginning with dots must remain valid.'
  $checks.Add('production path contracts reject ambiguous roots, traversal, dot segments and alternate streams while accepting ordinary local paths')
}
function Assert-DirectoryPins {
  $open = [Garrett.ServiceDataAccess].GetMethod('Open', [Reflection.BindingFlags]'NonPublic,Static')
  Assert-True ($null -ne $open) 'The production handle-opening method must exist.'
  $results = @()
  foreach ($case in @(@{ name = 'ancestor'; change = $false }, @{ name = 'data'; change = $true })) {
    $leaf = 'pin-' + $case.name
    $path = New-LegacyDirectory $leaf
    $arguments = [object[]]@([string]$path, [bool]$case.change, $false)
    $handle = $open.Invoke($null, $arguments)
    $refused = $false
    $heldPath = $path
    try {
      Assert-True ([bool]$arguments[2]) 'The production handle must refer to the synthetic directory.'
      try {
        Rename-Item -LiteralPath $path -NewName ($leaf + '-while-held') -ErrorAction Stop
        $heldPath = Join-Path $scratch ($leaf + '-while-held')
      } catch { $refused = $true }
    } finally { $handle.Dispose() }
    $released = $false
    try {
      Rename-Item -LiteralPath $heldPath -NewName ($leaf + '-released') -ErrorAction Stop
      $released = $true
    } catch { }
    $results += [pscustomobject]@{ access_mode = $case.name; refused_while_held = $refused; renamed_after_release = $released }
  }
  [pscustomobject]@{ directory_pin_control = $true; cases = $results; host_service_changes = $false } | ConvertTo-Json -Depth 4
  Assert-True (@($results | Where-Object { -not $_.refused_while_held -or -not $_.renamed_after_release }).Count -eq 0) 'Both production directory handle modes must prevent replacement only while held.'
  $checks.Add('actual ancestor and data handles prevent replacement while held and permit rename after release')
}
function Assert-ObjectSecurityWrites {
  $binding = [Reflection.BindingFlags]'NonPublic,Static'
  $open = [Garrett.ServiceDataAccess].GetMethod('Open', $binding)
  $write = [Garrett.ServiceDataAccess].GetMethod('WriteSecurity', $binding)
  Assert-True ($null -ne $open -and $null -ne $write) 'The production object security writer must exist.'
  $target = New-LegacyDirectory 'writer-target'
  $outside = New-LegacyDirectory 'writer-outside'
  $outsideFile = Join-Path $outside 'synthetic.db'
  Set-Content -LiteralPath $outsideFile -Value 'synthetic writer control'
  $beforeLink = (Get-Acl -LiteralPath $outsideFile).Sddl
  New-Item -ItemType HardLink -Path (Join-Path $target 'linked.db') -Target $outsideFile | Out-Null
  $beforeWrite = (Get-Acl -LiteralPath $outsideFile).Sddl
  Assert-True ($beforeLink -ceq $beforeWrite) 'Creating the synthetic hard link must not change its target policy.'
  $descriptor = New-Object Security.AccessControl.RawSecurityDescriptor(('O:' + $identity.User.Value + 'D:P(A;OICI;FA;;;' + $identity.User.Value + ')(A;OICI;FR;;;AU)'))
  $arguments = [object[]]@([string]$target, $true, $false)
  $handle = $open.Invoke($null, $arguments)
  try {
    # DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION. No owner change or privilege is requested.
    $write.Invoke($null, [object[]]@([Microsoft.Win32.SafeHandles.SafeFileHandle]$handle, [uint32]2147483652, [Security.AccessControl.RawSecurityDescriptor]$descriptor))
  } finally { $handle.Dispose() }
  $unchanged = (Get-Acl -LiteralPath $outsideFile).Sddl -ceq $beforeWrite
  $protected = (Get-Acl -LiteralPath $target).AreAccessRulesProtected
  $newFile = Join-Path $target 'new.db'
  Set-Content -LiteralPath $newFile -Value 'synthetic new child'
  $rules = (Get-Acl -LiteralPath $newFile).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
  $inherits = @($rules | Where-Object { $_.IdentityReference.Value -eq 'S-1-5-11' -and $_.IsInherited }).Count -gt 0
  [pscustomobject]@{ object_security_control = $true; outside_inode_acl_unchanged = $unchanged; parent_policy_protected = $protected; new_child_inherits_policy = $inherits; host_service_changes = $false } | ConvertTo-Json
  Assert-True ($unchanged -and $protected -and $inherits) 'The actual writer must change only its checked object and preserve new-child inheritance.'
  $checks.Add('actual object security writes leave existing hard-linked targets unchanged and preserve inheritance for new children')
}

Assert-SettingsPaths
if ($Mode -eq 'paths') {
  [pscustomobject]@{ mode = $Mode; checks = @($checks.ToArray()); host_service_changes = $false; fixture = $scratch } | ConvertTo-Json -Depth 4
  return
}
if ($Mode -eq 'unelevated') {
  if ($elevated) { throw 'This mode requires an actual unelevated process.' }
  $fixture = New-LegacyDirectory 'unelevated'
  $before = (Get-Acl -LiteralPath $fixture).Sddl
  Assert-Refused { Protect-ServiceData $fixture } 'The actual unelevated caller must be rejected.'
  Assert-True ((Get-Acl -LiteralPath $fixture).Sddl -eq $before) 'Refusal must leave the fixture unchanged.'
  Assert-PathContracts
  Assert-DirectoryPins
  Assert-ObjectSecurityWrites
  $checks.Add('production helper compiles and refuses the actual unelevated caller without changing its fixture')
  [pscustomobject]@{ mode = $Mode; checks = @($checks.ToArray()); elevated_controls = 'not run'; fixture = $scratch } | ConvertTo-Json -Depth 4
  return
}
if (-not $elevated) { throw 'BLOCKED: the complete ACL integration controls require an actual elevated Windows runner.' }

$fresh = Join-Path $scratch 'fresh'
$guard = Protect-ServiceData $fresh
try {
  Assert-PathContracts
  Assert-DirectoryPins
  Assert-ObjectSecurityWrites
  Assert-Private $fresh $true
  $guard.EnsurePrivateFile('service.conf')
  Assert-Private (Join-Path $fresh 'service.conf') $false
  Set-Content -LiteralPath (Join-Path $fresh 'service.conf') -Value 'SYNTHETIC=only'
  $guard.EnsurePrivateFile('service.conf')
  Assert-True ((Get-Content -Raw -LiteralPath (Join-Path $fresh 'service.conf')).Trim() -eq 'SYNTHETIC=only') 'Existing private file contents must survive.'
  $guard.EnsurePrivateFile('setup.answers')
  $answersFile = Join-Path $fresh 'setup.answers'
  $setup = Join-Path $PSScriptRoot '..\..\server\setup.mjs'
  $priorErrorPreference = $ErrorActionPreference
  try {
    # The wizard writes its prompts to stderr. Check its exit status explicitly on Windows PowerShell too.
    $ErrorActionPreference = 'Continue'
    (@('9000', 'sentinel.example.internal', '', '', '', '', '') -join "`n") | & node $setup --install $answersFile --no-memory 2>&1 | Out-Null
    $wizardExit = $LASTEXITCODE
  } finally { $ErrorActionPreference = $priorErrorPreference }
  Assert-True ($wizardExit -eq 0) 'The actual setup wizard must be able to overwrite its private answers file.'
  Assert-Private $answersFile $false
  Assert-True ((Get-Content -LiteralPath $answersFile) -contains 'PORT=9000') 'The actual wizard must preserve its expected output.'
  Assert-Refused { Rename-Item -LiteralPath $fresh -NewName 'replaced' -ErrorAction Stop } 'The open directory guard must prevent replacement.'
  foreach ($name in @('..\outside', '../outside', '.', '..', 'file:stream')) {
    Assert-Refused { $guard.EnsurePrivateFile($name) } 'Private file creation must stay in the data directory and refuse dot segments or alternate streams.'
  }
  $guard.EnsurePrivateFile('..outside')
  Assert-Private (Join-Path $fresh '..outside') $false
} finally { $guard.Dispose() }
Rename-Item -LiteralPath $fresh -NewName 'released'
$checks.Add('fresh private files support configuration writes and the actual wizard while directories stay pinned until release')

$legacy = New-LegacyDirectory 'legacy'
$nested = Join-Path $legacy 'memory'
New-Item -ItemType Directory -Path $nested | Out-Null
$record = Join-Path $nested 'facts.db'
Set-Content -LiteralPath $record -Value 'synthetic historical state'
$guard = Protect-ServiceData $legacy
try {
  Assert-Private $legacy $true
  Assert-Private $nested $true
  Assert-Private $record $false
  Assert-True ((Get-Content -Raw -LiteralPath $record).Trim() -eq 'synthetic historical state') 'The upgrade must preserve existing data.'
} finally { $guard.Dispose() }
$checks.Add('legacy current-administrator ownership and explicit Everyone access are replaced on every existing object')

# Check the shared owner predicate, including the service account that creates SQLite files.
$ownerPolicy = [Garrett.ServiceDataAccess].GetMethod('OwnerAllowed', [Reflection.BindingFlags]'NonPublic,Static')
foreach ($owner in @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-19', $identity.User.Value)) {
  Assert-True ([bool]$ownerPolicy.Invoke($null, [object[]]@([string]$owner, [string]$identity.User.Value))) 'A legitimate owner was rejected by the policy.'
}
Assert-True (-not [bool]$ownerPolicy.Invoke($null, [object[]]@('S-1-5-21-999-998-997-1234', [string]$identity.User.Value))) 'An unrelated owner must not be admitted.'
$checks.Add('owner policy admits the actual elevated installer and service identities while rejecting an unrelated owner')

$outside = New-LegacyDirectory 'outside'
$outsideFile = Join-Path $outside 'unchanged.txt'
Set-Content -LiteralPath $outsideFile -Value 'synthetic external object'
$outsideAcl = (Get-Acl -LiteralPath $outside).Sddl
$outsideFileAcl = (Get-Acl -LiteralPath $outsideFile).Sddl
$junction = Join-Path $scratch 'root-junction'
New-Item -ItemType Junction -Path $junction -Target $outside | Out-Null
Assert-Refused { Protect-ServiceData $junction } 'A reparse root must be rejected.'
Assert-Refused { Protect-ServiceData (Join-Path $junction 'new-data') } 'A reparse ancestor must be rejected.'
Assert-True (-not (Test-Path -LiteralPath (Join-Path $outside 'new-data'))) 'The reparse target must not receive a new directory.'
$childRoot = New-LegacyDirectory 'child-junction'
New-Item -ItemType Junction -Path (Join-Path $childRoot 'redirect') -Target $outside | Out-Null
Assert-Refused { Protect-ServiceData $childRoot } 'A reparse descendant must be rejected.'
Assert-True ((Get-Acl -LiteralPath $outside).Sddl -eq $outsideAcl) 'A refused reparse target ACL must remain unchanged.'
Assert-True ((Get-Acl -LiteralPath $outsideFile).Sddl -eq $outsideFileAcl) 'A refused reparse target file ACL must remain unchanged.'
$checks.Add('reparse roots, ancestors and descendants are refused without touching the redirected target')

$hardRoot = New-LegacyDirectory 'hard-link'
New-Item -ItemType HardLink -Path (Join-Path $hardRoot 'linked.db') -Target $outsideFile | Out-Null
Assert-Refused { Protect-ServiceData $hardRoot } 'A multiply-linked data file must be refused.'
Assert-True ((Get-Acl -LiteralPath $outsideFile).Sddl -eq $outsideFileAcl) 'A refused hard-link target ACL must remain unchanged.'
$checks.Add('hard links cannot redirect ACL changes to a file outside the data tree')

$ordinaryFile = Join-Path $scratch 'not-a-directory'
Set-Content -LiteralPath $ordinaryFile -Value 'synthetic ordinary file'
$ordinaryAcl = (Get-Acl -LiteralPath $ordinaryFile).Sddl
Assert-Refused { Protect-ServiceData $ordinaryFile } 'A regular file must not be accepted as the data directory.'
Assert-True ((Get-Acl -LiteralPath $ordinaryFile).Sddl -eq $ordinaryAcl) 'A refused regular-file root must remain unchanged.'
$deep = New-LegacyDirectory 'deep'
$cursor = $deep
foreach ($level in 1..34) { $cursor = Join-Path $cursor 'd'; New-Item -ItemType Directory -Path $cursor | Out-Null }
Assert-Refused { Protect-ServiceData $deep } 'Tree depth must be bounded.'
$checks.Add('wrong object types and excessive depth propagate failure before secret writes')

[pscustomobject]@{ mode = $Mode; checks = @($checks.ToArray()); host_service_changes = $false; fixture = $scratch } | ConvertTo-Json -Depth 4
