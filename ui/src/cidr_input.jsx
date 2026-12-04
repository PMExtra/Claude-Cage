import React, { useRef } from "react";
import "./cidr_input.css";

export function CidrInput({ value = "", onChange, disabled, ...props }) {
  const input = useRef(null);
  const showSuffix = !value.includes("/");

  function appendSlash() {
    if (input.current.matches(":disabled") || input.current.readOnly) return;
    input.current.focus();
    input.current.setSelectionRange(value.length, value.length);
    onChange(value + "/");
  }

  return (
    <span className="cidr-input">
      <input {...props} type="text" ref={input} value={value} disabled={disabled}
        spellCheck={false} autoComplete="off" onChange={(e) => onChange(e.target.value)}
        onKeyDown={(e) => {
          if (showSuffix && e.key === "ArrowRight" && !e.shiftKey && !e.ctrlKey &&
              !e.altKey && !e.metaKey && !e.nativeEvent.isComposing) {
            e.preventDefault();
            appendSlash();
          }
        }} />
      {showSuffix && (
        <span className="cidr-input-hint" aria-hidden="true">
          <span className="cidr-input-measure">{value}</span>
          <span className="cidr-input-suffix" onMouseDown={(e) => e.preventDefault()}
            onClick={appendSlash}>/32</span>
        </span>
      )}
    </span>
  );
}
