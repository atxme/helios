// IFC-01. Supply AcceptedTls(client fingerprint, gateway fingerprint, pin)
// from the chosen trust scenario. No admission or PQ authorization here.
rule MutualTls:
  [ AcceptedTls(f,g,a), Fr(~c) ]
  --[ ChannelAuthenticatedAtGateway(~c,f,'gateway'),
      ChannelAuthenticatedAtOrion(~c,g,a) ]->
  [ !Endpoint(~c,'orion',f), !Endpoint(~c,'gateway',g),
    Idle(~c,'orion','gateway'), Idle(~c,'gateway','orion'), Out(~c) ]

// A controlled endpoint has no honest application on that side.
#ifdef CLIENT
rule ControlledClient:
  [ ClientAccess(f,g), Fr(~c) ]
  --[ ChannelAuthenticatedAtGateway(~c,f,'gateway'), Controlled(~c,'orion',f) ]->
  [ !Remote(~c,'orion',f), !Endpoint(~c,'gateway',g),
    Idle(~c,'orion','gateway'), Idle(~c,'gateway','orion'), Out(~c) ]
#endif
#ifdef SERVER
rule ControlledServer:
  [ ServerAccess(f,g,a), Fr(~c) ]
  --[ ChannelAuthenticatedAtOrion(~c,g,a), Controlled(~c,'gateway',g) ]->
  [ !Remote(~c,'gateway',g), !Endpoint(~c,'orion',f),
    Idle(~c,'orion','gateway'), Idle(~c,'gateway','orion'), Out(~c) ]
#endif

// Applications take Idle on send and return it on receipt. Frames can
// remain pending forever. A dropped direction cannot carry a later frame.
rule Lose:
  [ Frame(c,u,v,m) ] --[ Lost(c,u,v,m) ]-> []

#ifdef CLIENT | SERVER
rule RemoteSend:
  [ !Remote(c,u,f), Idle(c,u,v), In(<c,m>) ]
  --[ RemoteSent(c,u,v,m) ]->
  [ Frame(c,u,v,m) ]

rule RemoteRead:
  [ !Remote(c,v,f), Frame(c,u,v,m) ]
  --[ RemoteRead(c,u,v,m) ]->
  [ Idle(c,u,v), Out(m) ]
#endif
