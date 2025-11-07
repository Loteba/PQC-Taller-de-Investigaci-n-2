(()=>{
  if(typeof Chart === 'undefined') return;

  try{
    // Global defaults (conservadores + visuales)
    Chart.defaults.color = '#cfe3ff';
    Chart.defaults.font = Chart.defaults.font || {};
    Chart.defaults.font.family = 'ui-sans-serif, system-ui, Segoe UI, Roboto, Ubuntu, Arial';
    Chart.defaults.font.size = 12;
    Chart.defaults.responsive = true;
    // Respetar tamaños existentes; no forzar maintainAspectRatio global
    Chart.defaults.elements = Chart.defaults.elements || {};
    Chart.defaults.elements.line = Chart.defaults.elements.line || {};
    Chart.defaults.elements.point = Chart.defaults.elements.point || {};
    Chart.defaults.elements.line.borderWidth = Chart.defaults.elements.line.borderWidth ?? 2.2;
    Chart.defaults.elements.line.tension = Chart.defaults.elements.line.tension ?? 0.25;
    Chart.defaults.elements.point.radius = Chart.defaults.elements.point.radius ?? 2;
    Chart.defaults.elements.point.hoverRadius = Chart.defaults.elements.point.hoverRadius ?? 4;
    Chart.defaults.datasets = Chart.defaults.datasets || {};
    Chart.defaults.datasets.line = Chart.defaults.datasets.line || {};
    Chart.defaults.datasets.line.fill = Chart.defaults.datasets.line.fill ?? false;
    Chart.defaults.plugins = Chart.defaults.plugins || {};
    Chart.defaults.plugins.legend = Chart.defaults.plugins.legend || {labels:{}};
    if(Chart.defaults.plugins.legend.labels){ Chart.defaults.plugins.legend.labels.boxWidth = Chart.defaults.plugins.legend.labels.boxWidth ?? 10; }
    Chart.defaults.plugins.tooltip = Chart.defaults.plugins.tooltip || {};
    Chart.defaults.plugins.tooltip.backgroundColor = Chart.defaults.plugins.tooltip.backgroundColor || 'rgba(12,18,34,0.9)';
    Chart.defaults.plugins.tooltip.borderColor = Chart.defaults.plugins.tooltip.borderColor || 'rgba(90,200,250,0.35)';
    Chart.defaults.plugins.tooltip.borderWidth = Chart.defaults.plugins.tooltip.borderWidth ?? 1;
    Chart.defaults.plugins.tooltip.padding = Chart.defaults.plugins.tooltip.padding ?? 10;
    Chart.defaults.animation = Chart.defaults.animation || {};
    Chart.defaults.animation.duration = Chart.defaults.animation.duration ?? 400;
  }catch(e){ /* suave */ }

  // Paleta automática si no hay colores
  const PALETTE = ['#5ac8fa','#8bc34a','#f59e0b','#ef4444','#6366f1','#22c55e'];
  const withAlpha = (hex, a)=>{
    const c = (hex||'#5ac8fa').replace('#','');
    const r=parseInt(c.substring(0,2),16)||90, g=parseInt(c.substring(2,4),16)||200, b=parseInt(c.substring(4,6),16)||250;
    return `rgba(${r},${g},${b},${a})`;
  };

  const palettePlugin = {
    id: 'autoPalette',
    beforeUpdate(chart){
      (chart?.data?.datasets||[]).forEach((ds,i)=>{
        const base = PALETTE[i % PALETTE.length];
        if(!ds.borderColor) ds.borderColor = base;
        const isBar = (ds.type === 'bar') || (chart.config?.type === 'bar');
        if(isBar){
          if(!ds.backgroundColor) ds.backgroundColor = withAlpha(base, 0.6);
          if(ds.borderWidth == null) ds.borderWidth = 0;
        } else if(ds.fill && !ds.backgroundColor){
          ds.backgroundColor = withAlpha(base, 0.18);
        }
      });
    }
  };

  // Sombra sutil para realce
  const shadowPlugin = {
    id: 'shadowGlow',
    beforeDatasetsDraw(chart){
      const ctx = chart?.ctx; if(!ctx) return;
      ctx.save();
      ctx.shadowColor = 'rgba(90,200,250,0.35)';
      ctx.shadowBlur = 12; ctx.shadowOffsetX = 0; ctx.shadowOffsetY = 0;
    },
    afterDatasetsDraw(chart){ try{ chart.ctx.restore(); }catch(_){ } }
  };

  try{ Chart.register(palettePlugin, shadowPlugin); }catch(_){ /* Chart v3/v4 OK */ }
})();
