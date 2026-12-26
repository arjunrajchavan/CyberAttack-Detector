import { Component, Fragment } from 'react';

/** Stops one broken view from blanking the whole dashboard; Retry re-mounts the children. */
export default class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { error: null, attempt: 0 };
  }

  static getDerivedStateFromError(error) {
    return { error };
  }

  componentDidCatch(error, info) {
    console.error('View failed to render', error, info?.componentStack);
  }

  render() {
    const { error, attempt } = this.state;
    if (!error) return <Fragment key={attempt}>{this.props.children}</Fragment>;
    return <section className="panel api-state-inline" role="alert">
      <strong>{this.props.title ?? 'This view could not be displayed'}</strong>
      <span>{error instanceof Error ? error.message : String(error)}</span>
      <button className="button-secondary" type="button" onClick={() => this.setState((s) => ({ error: null, attempt: s.attempt + 1 }))}>Retry</button>
    </section>;
  }
}
