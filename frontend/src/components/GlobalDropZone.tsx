import { useEffect, useState } from "react";
import { useLocation } from "react-router-dom";
import { FileUp, Upload } from "lucide-react";
import { useDropStore } from "../store/dropStore";

/**
 * Catches files dropped ANYWHERE in the window and routes them to the page that
 * knows what to do with them (Vault → upload, Import → add to selection). A
 * full-screen overlay appears only while a file is actually being dragged, so it
 * never gets in the way of normal use. Pages consume the files via `dropStore`.
 */
export default function GlobalDropZone() {
  const location = useLocation();
  const setFiles = useDropStore((s) => s.setFiles);
  const [over, setOver] = useState(false);

  const onImport = location.pathname === "/import";
  const supported = location.pathname === "/" || onImport;

  useEffect(() => {
    const hasFiles = (e: DragEvent) => Array.from(e.dataTransfer?.types ?? []).includes("Files");
    // Show while a file is over the window; hide the moment it leaves the
    // viewport edges, is dropped, or the drag ends. No enter/leave counter —
    // that desynced with many nested elements and left the overlay stuck.
    const onOver = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      // Always swallow the drop so the browser never navigates to the file,
      // but only surface the overlay where a drop actually does something.
      e.preventDefault();
      if (supported) setOver(true);
    };
    const onLeave = (e: DragEvent) => {
      if (e.clientX <= 0 || e.clientY <= 0 || e.clientX >= window.innerWidth || e.clientY >= window.innerHeight) {
        setOver(false);
      }
    };
    const onDrop = (e: DragEvent) => {
      if (!hasFiles(e)) {
        setOver(false);
        return;
      }
      e.preventDefault();
      setOver(false);
      if (!supported) return; // ignore drops outside Vault / Import
      const files = Array.from(e.dataTransfer?.files ?? []);
      if (files.length) setFiles(files);
    };
    const onEnd = () => setOver(false);

    window.addEventListener("dragover", onOver);
    window.addEventListener("dragleave", onLeave);
    window.addEventListener("drop", onDrop);
    window.addEventListener("dragend", onEnd);
    return () => {
      window.removeEventListener("dragover", onOver);
      window.removeEventListener("dragleave", onLeave);
      window.removeEventListener("drop", onDrop);
      window.removeEventListener("dragend", onEnd);
    };
  }, [supported, setFiles]);

  // over only becomes true on supported pages, so no unsupported state here.
  if (!over) return null;

  const Icon = onImport ? Upload : FileUp;
  const message = onImport ? "Rilascia per aggiungere all'import" : "Rilascia per caricare nel vault";

  return (
    // pointer-events-none so the window-level drop handler stays in charge; this
    // is purely a visual cue.
    <div className="anim-fade pointer-events-none fixed inset-0 z-[80] flex items-center justify-center bg-slate-950/60 p-6 backdrop-blur-sm">
      <div className="flex flex-col items-center gap-4 rounded-2xl border-2 border-dashed border-accent-400 px-10 py-12 text-center text-white">
        <Icon size={44} className="text-accent-400" />
        <p className="text-lg font-semibold">{message}</p>
      </div>
    </div>
  );
}
