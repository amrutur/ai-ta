/**
 * jupyterlab-aita: the AI-TA tutor in JupyterLab's right sidebar.
 */

import {
  ILayoutRestorer,
  JupyterFrontEnd,
  JupyterFrontEndPlugin
} from '@jupyterlab/application';
import { ICommandPalette } from '@jupyterlab/apputils';
import { INotebookTracker } from '@jupyterlab/notebook';
import { IRenderMimeRegistry } from '@jupyterlab/rendermime';
import { ISettingRegistry } from '@jupyterlab/settingregistry';
import { LabIcon } from '@jupyterlab/ui-components';

import { TutorPanel } from './panel';

const PLUGIN_ID = 'jupyterlab-aita:plugin';
const OPEN = 'aita:open';

export const aitaIcon = new LabIcon({
  name: 'aita:tutor',
  svgstr:
    '<svg xmlns="http://www.w3.org/2000/svg" width="16" viewBox="0 0 24 24">' +
    '<path class="jp-icon3" fill="#616161" d="M4 4h16a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H9l-5 4v-4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2zm3 5v2h10V9H7zm0 4v2h7v-2H7z"/>' +
    '</svg>'
});

const plugin: JupyterFrontEndPlugin<void> = {
  id: PLUGIN_ID,
  description: 'AI-TA tutor side panel',
  autoStart: true,
  requires: [INotebookTracker, IRenderMimeRegistry],
  optional: [ISettingRegistry, ILayoutRestorer, ICommandPalette],
  activate: async (
    app: JupyterFrontEnd,
    tracker: INotebookTracker,
    rendermime: IRenderMimeRegistry,
    registry: ISettingRegistry | null,
    restorer: ILayoutRestorer | null,
    palette: ICommandPalette | null
  ) => {
    let settings: ISettingRegistry.ISettings | null = null;
    if (registry) {
      try {
        settings = await registry.load(PLUGIN_ID);
      } catch (e) {
        console.warn('jupyterlab-aita: settings not loaded', e);
      }
    }
    // The student preview opens as a notebook next to the instructor's (author mode).
    const openNotebook = async (path: string, content: object) => {
      await app.serviceManager.contents.save(path, { type: 'notebook', format: 'json', content });
      const w: any = await app.commands.execute('docmanager:open', { path });
      await w?.context?.revert?.(); // already open: show the new content
    };
    const panel = new TutorPanel(rendermime, settings, openNotebook);
    panel.title.icon = aitaIcon;
    app.shell.add(panel, 'right', { rank: 600 });
    restorer?.add(panel, 'aita-panel');

    // Follow the notebook the student works in; other documents leave the panel as it was.
    const follow = () => void panel.setNotebook(tracker.currentWidget);
    tracker.currentChanged.connect(follow);
    settings?.changed.connect(() => {
      void panel.setNotebook(null).then(follow);
    });
    follow();

    app.commands.addCommand(OPEN, {
      label: 'AI-TA: Open tutor panel',
      icon: aitaIcon,
      execute: () => app.shell.activateById(panel.id)
    });
    palette?.addItem({ command: OPEN, category: 'AI-TA' });
  }
};

export default plugin;
