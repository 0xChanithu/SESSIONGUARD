import React from 'react';
import ReactDOM from 'react-dom/client';
import '../dashboard/styles/index.css';
import { WarningApp } from './WarningApp';

ReactDOM.createRoot(document.getElementById('root')!).render(
  React.createElement(
    React.StrictMode,
    null,
    React.createElement(WarningApp, null)
  )
);
