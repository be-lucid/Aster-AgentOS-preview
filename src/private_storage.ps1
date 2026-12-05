$ErrorActionPreference='Stop'
$target=[IO.Path]::GetFullPath($env:AGENTOS_PRIVATE_CHECK)
$service=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$trusted=@($service,'S-1-5-18','S-1-5-32-544','S-1-3-4')
$node=$target
while ($node) {
    $item=[IO.FileInfo]::new($node)
    if ([IO.Directory]::Exists($node)) { $item=[IO.DirectoryInfo]::new($node) }
    if (-not $item.Exists -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'PRIVATE_PATH_REQUIRED' }
    $acl=$item.GetAccessControl()
    $descriptor=$acl.GetSecurityDescriptorBinaryForm()
    if ([BitConverter]::ToUInt32($descriptor,16) -eq 0) { throw 'PRIVATE_DACL_REQUIRED' }
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted[0..2]) { throw 'PRIVATE_OWNER_REQUIRED' }
    $mask=if ($node -eq [IO.Path]::GetPathRoot($node)) { 0x100C0040L } else { 0x500D0156L }
    if ($node -eq $target -and $env:AGENTOS_PRIVATE_CONFIDENTIAL -eq '1') { $mask=$mask -bor 0x90000001L }
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if (($rule.PropagationFlags -band 2) -or $rule.AccessControlType -ne 'Allow') { continue }
        if (([long]$rule.FileSystemRights -band $mask) -and $rule.IdentityReference.Value -notin $trusted) { throw 'PRIVATE_WRITER_REQUIRED' }
    }
    $parent=[IO.Path]::GetDirectoryName($node.TrimEnd('\'))
    if ($node -eq [IO.Path]::GetPathRoot($node)) { break }
    if ($parent -and $parent.EndsWith(':')) { $parent+='\' }
    $node=$parent
}
