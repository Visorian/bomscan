<template>
  <details class="computed-limits">
    <summary>What a computed inventory can and can't tell</summary>
    <ul>
      <li>
        bomscan scanned each enabled Dockerfile's final stage. If the native scanner detects
        packages it cannot identify, the build needs Syft to complete the scan. The filesystem
        fingerprint differs from a registry digest, and nothing attests the inventory.
      </li>
      <li>
        The builds ran the repository's <code>RUN</code> commands with the build runtime's network
        access.
      </li>
      <li>
        The engine supports a Dockerfile subset: <code>ADD</code>, <code>VOLUME</code>,
        <code>ONBUILD</code>, heredocs, <code>COPY --link</code> or <code>--chmod</code>,
        <code>RUN --network</code> and secret, SSH or tmpfs mounts fail, and <code>CMD</code> and
        <code>ENTRYPOINT</code> must use JSON form.
      </li>
      <li>
        Mutable base image tags, unlocked installs and package upgrades resolve when bomscan builds,
        so the inventory can differ from an image CI built from the same commit earlier.
      </li>
      <li>
        The engine keeps each finished <code>RUN</code> step's result, keyed on the state before it
        and the instruction's text, and never expires it. An unlocked install resolves once and
        later builds with the same inputs reuse it, so they don't pick up newer packages.
      </li>
      <li>
        The checkout holds the commit and the tags that point at it, as a CI job building it would.
        Build arguments, secrets and other Git history are not part of it, and they can change
        stamped versions.
      </li>
      <li>
        Published image SBOMs take precedence unless you explicitly select a Dockerfile scan in the
        browser.
      </li>
    </ul>
  </details>
</template>

<style scoped>
.computed-limits {
  max-width: 90ch;
  margin: 0 0 12px;
  color: var(--muted);
  font-size: var(--text-md);
}
.computed-limits summary {
  cursor: pointer;
  color: var(--text);
}
.computed-limits ul {
  margin: 8px 0 0;
  padding-left: 20px;
}
.computed-limits li + li {
  margin-top: 4px;
}
.computed-limits code {
  font-family: ui-monospace, monospace;
  font-size: var(--text-sm);
}
</style>
