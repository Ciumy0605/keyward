import { create } from "zustand";

/**
 * Files dropped anywhere on the window land here, and whichever page is mounted
 * picks them up: the Import page appends them to its selection, the Vault page
 * opens the upload dialog primed with them. Kept as a tiny store so the global
 * drop handler in the layout never needs to know about page internals.
 */
interface DropState {
  files: File[];
  setFiles: (files: File[]) => void;
  clear: () => void;
}

export const useDropStore = create<DropState>((set) => ({
  files: [],
  setFiles: (files) => set({ files }),
  clear: () => set({ files: [] }),
}));
