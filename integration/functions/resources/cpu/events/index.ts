for await(const event of new EventManager()){
 if(event.event_type==='Shutdown'||event.event_type==='UncaughtException'||event.event_type==='Boot')console.log('RESOURCE_EVENT '+JSON.stringify({type:event.event_type,...event.event}));
}
