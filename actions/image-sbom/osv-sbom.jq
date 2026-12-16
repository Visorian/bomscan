# Prepares a CycloneDX SBOM for OSV-Scanner, whose CycloneDX reader takes a component's name,
# version and purl distro as they are. OSV keys Debian advisories by source package, source version
# and major release, and Go's standard library by a version without the `go` prefix syft records.
# syft names the source package, and its version when it differs, in the purl's `upstream` qualifier.
# All components, nested ones included, are normalized so OSV-Scanner reads the same input at every depth.

def urldecode:
  gsub("%(?<hex>[0-7][0-9A-Fa-f])";
    [.hex | ascii_downcase | explode[] | if . >= 97 then . - 87 else . - 48 end] as $digits
    | [$digits[0] * 16 + $digits[1]] | implode);

def normalize_component:
  if type == "object" then
    (if (.components | type == "array") then .components |= map(normalize_component) else . end)
    | if ((.purl | type == "string") and (.purl | startswith("pkg:deb/"))) then
        (.purl | index("#")) as $hash
        | (if $hash then .purl[:$hash] else .purl end) as $before_fragment
        | (if $hash then .purl[$hash:] else "" end) as $fragment
        | ($before_fragment | index("?")) as $q
        | if $q then
            ($before_fragment[:$q + 1]) as $base
            | ($before_fragment[$q + 1:]) as $query
            | (($query | capture("(?:^|&)upstream=(?<source>[^&]+)").source | urldecode) // null) as $upstream
            | .purl = ($base + ($query | sub("(?<prefix>(?:^|&)distro=debian-[0-9]+)(?:[.][0-9]+)+(?=&|$)"; "\(.prefix)")) + $fragment)
            | if $upstream then
                ($upstream | index("@")) as $at
                | (if $at then $upstream[:$at] else $upstream end) as $name
                | (if $at then $upstream[$at + 1:] else null end) as $version
                | (if $name != "" then .name = $name else . end)
                | (if $version != null and $version != "" then .version = $version else . end)
              else . end
          else . end
      elif ((.purl | type == "string") and (.purl | startswith("pkg:golang/stdlib@"))) then
        .purl |= sub("^pkg:golang/stdlib@go(?=[0-9])"; "pkg:golang/stdlib@")
        | if (.version | type == "string") then .version |= sub("^go(?=[0-9])"; "") else . end
      else . end
  else . end;

if (type == "object" and (.components | type == "array")) then
  .components |= map(normalize_component)
else . end
