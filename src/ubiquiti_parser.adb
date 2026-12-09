with Ada.Command_Line;
with Ada.Text_IO;
with Ubiquiti;
with Ubiquiti.Sample;

--  Not proved: SPARK can't model writing to standard error or setting the
--  exit status. All the parsing it calls is in the proved Ubiquiti package.
procedure Ubiquiti_Parser with SPARK_Mode => Off is
   use type Ubiquiti.Status;

   Result : Ubiquiti.Packet;
   Error  : Ubiquiti.Status;
begin
   Ubiquiti.Parse (Ubiquiti.Sample.Sample_Packet, Result, Error);

   if Error /= Ubiquiti.OK then
      Ada.Text_IO.Put_Line
        (Ada.Text_IO.Standard_Error,
         "Failed to parse: " & Ubiquiti.Status'Image (Error));
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
      return;
   end if;

   for I in 1 .. Result.Count loop
      Ada.Text_IO.Put_Line (Ubiquiti.Image (Result.Addresses (I)));
   end loop;
end Ubiquiti_Parser;
